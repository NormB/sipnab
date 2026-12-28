// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Modal popup rendering: save, name-address, file-open (browser +
//! manual path), filter and settings dialogs.

use crate::tui::{
    ALL_METHODS_IDX, App, Block, Borders, CANCEL_BUTTON_IDX, Clear, Color, Constraint,
    FILTER_BUTTON_IDX, FILTER_METHODS, FilterDialogState, Layout, Line, METHOD_CHECKBOX_BASE,
    Modifier, Paragraph, Rect, SaveFormat, Span, Style, Theme,
};

/// Compute a centered popup rectangle within the given area, clamping the
/// requested `width`/`height` to the area's size. Pure.
pub(in crate::tui) fn centered_popup(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}

/// The style of the selected item in a popup list: bold on the `selected`
/// band, in whichever of black and white contrasts more with the band, or
/// bold reverse video under NO_COLOR, where no band may be painted.
///
/// The text was always black. On the default yellow band that is 4.0:1;
/// white is 5.25:1 (WCAG AA asks 4.5:1).
fn selected_item_style(theme: &Theme) -> Style {
    let bold = Style::default().add_modifier(Modifier::BOLD);
    if theme.no_color {
        return bold.add_modifier(Modifier::REVERSED);
    }
    match crate::tui::call_list::header_foreground(theme.selected) {
        Some(fg) => bold.bg(theme.selected).fg(fg),
        None => bold.add_modifier(Modifier::REVERSED),
    }
}

/// The style of the block cursor in a text field: black on a white block,
/// or reverse video under NO_COLOR. The block is a fixed color, not a theme
/// slot, so the NO_COLOR theme cannot blank it. Every text field uses this.
fn cursor_style(theme: &Theme) -> Style {
    if theme.no_color {
        return Style::default().add_modifier(Modifier::REVERSED);
    }
    Style::default().bg(Color::White).fg(Color::Black)
}

/// Build the styled spans for an editable path line: a header-colored label
/// followed by the path text with a reverse-video block cursor.
///
/// `cursor` is clamped into `path` and backed up to a `char` boundary, and
/// the cursor cell spans the whole (possibly multibyte) character under it,
/// so no byte offset used here can split a UTF-8 sequence. Shared by the
/// save dialog and the file-open manual-path dialog.
fn path_with_cursor_spans<'a>(
    label: &'a str,
    path: &'a str,
    cursor: usize,
    theme: &Theme,
) -> Vec<Span<'a>> {
    let cursor_style = cursor_style(theme);
    let text_style = Style::default()
        .fg(theme.foreground)
        .add_modifier(Modifier::BOLD);
    let mut spans: Vec<Span<'a>> = vec![Span::styled(label, Style::default().fg(theme.header))];
    if path.is_empty() {
        spans.push(Span::styled(" ", cursor_style));
        return spans;
    }
    let cursor = crate::text::floor_char_boundary(path, cursor);
    if cursor > 0 {
        spans.push(Span::styled(&path[..cursor], text_style));
    }
    match path[cursor..].chars().next() {
        Some(c) => {
            let cursor_end = cursor + c.len_utf8();
            spans.push(Span::styled(&path[cursor..cursor_end], cursor_style));
            if cursor_end < path.len() {
                spans.push(Span::styled(&path[cursor_end..], text_style));
            }
        }
        // Cursor at end — show a trailing block cursor.
        None => spans.push(Span::styled(" ", cursor_style)),
    }
    spans
}

/// Render the save dialog as a centered popup overlay: the editable path
/// (with a block cursor), the category-grouped format list with the current
/// selection marked, the dialog/message counts and the controls line. The
/// popup is sized to its content and, on short terminals, scrolled so the
/// selected format stays visible.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Full frame area the popup is centered within.
/// * `app` - Application state (save dialog state, theme).
///
/// # Side effects
/// Draws to `frame` (clearing the cells behind the popup); no state is
/// mutated.
/// `set_string` that declines to draw outside `area` instead of panicking.
///
/// `Buffer::set_string` panics on an out-of-bounds index. A popup whose rows
/// are computed from a constant height indexes past the bottom as soon as the
/// terminal is shorter than that constant, and on 2026-09-01 two of them did:
/// the settings popup below 6 rows, and the filter popup at sizes as ordinary
/// as 66x12. A panic takes the whole TUI with it, and resizing a terminal is
/// not an error case.
///
/// Also truncates to the remaining columns, so a long value cannot run past
/// the right edge into the border.
pub(in crate::tui) fn set_string_clipped(
    buf: &mut ratatui::buffer::Buffer,
    area: Rect,
    x: u16,
    y: u16,
    text: impl AsRef<str>,
    style: Style,
) {
    if y < area.y || y >= area.y.saturating_add(area.height) {
        return;
    }
    if x < area.x || x >= area.x.saturating_add(area.width) {
        return;
    }
    let remaining = area.x.saturating_add(area.width).saturating_sub(x);
    buf.set_stringn(x, y, text.as_ref(), remaining as usize, style);
}

pub(in crate::tui) fn render_save_popup(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let popup_width = 72.min(area.width.saturating_sub(4));

    // Build vertical format list grouped by category.
    let all_formats = [
        SaveFormat::Pcap,
        SaveFormat::PcapNg,
        SaveFormat::PcapNgAudio, // Packet capture
        SaveFormat::Txt,
        SaveFormat::SippXml, // SIP-Specific
        SaveFormat::Json,
        SaveFormat::Ndjson,
        SaveFormat::Csv, // Structured
        SaveFormat::Html,
        SaveFormat::Markdown, // Reporting
        SaveFormat::Wav,
        SaveFormat::RtpJson, // RTP/Media
        SaveFormat::Notes,   // Operator notes
    ];
    let mut fmt_lines: Vec<Line<'_>> = Vec::new();
    let mut selected_fmt_line = 0usize;
    let mut last_cat = "";
    for fmt in &all_formats {
        let cat = fmt.category();
        if cat != last_cat {
            // Category header
            if !last_cat.is_empty() {
                fmt_lines.push(Line::from("")); // spacer between categories
            }
            fmt_lines.push(Line::from(Span::styled(
                format!("  {cat}"),
                Style::default()
                    .fg(app.theme.accent)
                    .add_modifier(Modifier::BOLD),
            )));
            last_cat = cat;
        }
        let is_selected = *fmt == app.save.format;
        if is_selected {
            selected_fmt_line = fmt_lines.len();
        }
        let marker = if is_selected { "\u{25B8} " } else { "  " }; // ▸ or space
        let label_style = if is_selected {
            Style::default()
                .fg(app.theme.foreground)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(app.theme.muted)
        };
        let desc_style = if is_selected {
            Style::default().fg(app.theme.foreground)
        } else {
            Style::default().fg(app.theme.muted)
        };
        fmt_lines.push(Line::from(vec![
            Span::styled(format!("    {marker}"), label_style),
            Span::styled(format!("{:<9}", fmt.label()), label_style),
            Span::styled(format!(" {}", fmt.description()), desc_style),
        ]));
    }

    // What the save will write: the checked calls, or every call the list
    // shows when none is checked. "0 selected" read as "nothing will be
    // saved", and the count of every call held read as "all of them will be".
    let (saved, total) = (app.save.dialog_count, app.save.total_count);
    let selection = if app.save.selected_count > 0 {
        format!("{} checked", app.save.selected_count)
    } else if saved == total {
        "none checked, so all are saved".to_string()
    } else if app.save.format == crate::tui::SaveFormat::SippXml {
        "a scenario is one call".to_string()
    } else if matches!(app.current_view, crate::tui::View::CallFlow(_))
        && app.save.format == crate::tui::SaveFormat::Html
    {
        "from the call on screen".to_string()
    } else {
        "the ones shown".to_string()
    };
    let of_total = if saved == total {
        String::new()
    } else {
        format!(" of {total}")
    };
    let info_line = format!(
        "  Dialogs: {saved}{of_total} ({selection}) \u{00B7} Messages: {}",
        app.save.message_count
    );

    // Build the path display with a visible cursor (reverse video at cursor position)
    let path_spans =
        path_with_cursor_spans("  Save to: ", &app.save.path, app.save.cursor, &app.theme);

    // Three regions: the path and the selection count pinned at the top, the
    // key line pinned at the bottom, and the format list between them. Only
    // the list scrolls. The dialog used to scroll as one paragraph, so on a
    // 24-row terminal the count and the keys fell off the bottom, and
    // selecting a late format (WAV) pushed the path off the top.
    let mut header: Vec<Line<'_>> = vec![
        Line::from(""),
        Line::from(path_spans),
        Line::from(Span::styled(
            info_line,
            Style::default().fg(app.theme.muted),
        )),
    ];
    // A WAV or RTP JSON save writes streams, by the view's scope: say which
    // before Enter, as the status line says after.
    if matches!(app.save.format, SaveFormat::Wav | SaveFormat::RtpJson) {
        let scope = crate::tui::save::current_stream_scope(app);
        header.push(Line::from(Span::styled(
            crate::tui::save::scope_dialog_line(&scope),
            Style::default().fg(app.theme.foreground),
        )));
    }
    header.push(Line::from(""));
    let footer: Vec<Line<'_>> = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "  [Enter]",
                Style::default()
                    .fg(app.theme.good)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Save  "),
            Span::styled(
                "[Tab/\u{21E7}Tab]",
                Style::default()
                    .fg(app.theme.header)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Format  "),
            Span::styled(
                "[Esc]",
                Style::default()
                    .fg(app.theme.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Cancel"),
        ]),
    ];

    // Size the popup to its content, clamped to the terminal by
    // centered_popup.
    let needed_height = (header.len() + fmt_lines.len() + footer.len()) as u16 + 2;
    let popup_area = centered_popup(area, popup_width, needed_height);
    frame.render_widget(Clear, popup_area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Save capture ")
        .style(Style::default().bg(app.theme.background));
    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);

    let [header_area, list_area, footer_area] = Layout::vertical([
        Constraint::Length(header.len() as u16),
        Constraint::Min(1),
        Constraint::Length(footer.len() as u16),
    ])
    .areas(inner);
    let bg = Style::default().bg(app.theme.background);
    frame.render_widget(Paragraph::new(header).style(bg), header_area);
    frame.render_widget(Paragraph::new(footer).style(bg), footer_area);

    // Scroll the list so the SELECTED format row stays visible (stream views
    // default to WAV, which lives in the tail).
    let scroll = (selected_fmt_line as u16 + 1).saturating_sub(list_area.height);
    frame.render_widget(
        Paragraph::new(fmt_lines).scroll((scroll, 0)).style(bg),
        list_area,
    );
}

/// Render the "Name Address" popup: a row of the view's endpoints (Tab to
/// switch), the active IP (read-only), and that IP's editable name with a
/// block cursor. A validation error, when present, is shown inline so the
/// typed name can be corrected without closing the popup.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Full frame area the popup is centered within.
/// * `app` - Application state (name dialog state, theme).
///
/// # Side effects
/// Draws to `frame` (clearing the cells behind the popup); no state is
/// mutated.
pub(in crate::tui) fn render_name_popup(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let multi = app.name_dialog.targets.len() > 1;
    let mut lines: Vec<Line<'_>> = Vec::new();
    // Endpoint selector row (only when more than one endpoint is offered).
    if multi {
        let mut spans: Vec<Span<'_>> = vec![Span::styled(
            "  Endpoint: ",
            Style::default().fg(app.theme.muted),
        )];
        for (i, t) in app.name_dialog.targets.iter().enumerate() {
            let style = if i == app.name_dialog.active {
                selected_item_style(&app.theme)
            } else {
                Style::default().fg(app.theme.muted)
            };
            spans.push(Span::styled(format!(" {} ", t.ip), style));
            spans.push(Span::raw(" "));
        }
        lines.push(Line::from(spans));
    }
    lines.push(Line::from(vec![
        Span::styled("  IP:   ", Style::default().fg(app.theme.muted)),
        Span::styled(
            app.name_dialog.active_ip().to_string(),
            Style::default()
                .fg(app.theme.header)
                .add_modifier(Modifier::BOLD),
        ),
    ]));
    // Name field with a visible cursor block at the edit position.
    let name = app.name_dialog.active_name();
    let cursor = app.name_dialog.cursor.min(name.len());
    let (before, after) = name.split_at(cursor);
    let mut field: Vec<Span<'_>> = vec![
        Span::styled("  Name: ", Style::default().fg(app.theme.muted)),
        Span::raw(before.to_string()),
    ];
    let mut rest = after.chars();
    match rest.next() {
        Some(c) => {
            field.push(Span::styled(c.to_string(), cursor_style(&app.theme)));
            field.push(Span::raw(rest.as_str().to_string()));
        }
        None => field.push(Span::styled(" ", cursor_style(&app.theme))),
    }
    lines.push(Line::from(field));
    // Inline validation error: the popup stays open on failure so the typed
    // name can be corrected.
    if let Some(err) = &app.name_dialog.error {
        lines.push(Line::from(Span::styled(
            format!("  \u{26a0} {err}"),
            Style::default().fg(app.theme.warning),
        )));
    } else {
        lines.push(Line::from(""));
    }
    let hint = if multi {
        "  Tab switch endpoint · Enter save all · empty clears · Esc cancel"
    } else {
        "  Enter save · empty name clears · Esc cancel"
    };
    lines.push(Line::from(Span::styled(
        hint,
        Style::default().fg(app.theme.muted),
    )));

    // Sized to what it SAYS, not to a constant. The width was 60 and the
    // two-endpoint hint is 66 columns, so `Esc cancel` -- the only exit the
    // popup names -- fell off the right edge. `Paragraph` does not wrap here,
    // so an overlong line truncates in silence: nothing failed, and the one
    // line a stuck user needs was the one that went.
    //
    // Measuring the built lines also covers what a constant could not: an
    // IPv6 endpoint row, a long name, or an inline validation error, each of
    // which is longer than anything the original 60 was chosen for.
    let title = " Name Address ";
    let content = lines
        .iter()
        .map(ratatui::text::Line::width)
        .max()
        .unwrap_or(0);
    // +2 for the borders, +1 so the longest line is not flush against the
    // right edge; the title has to fit between the corners too.
    let desired = u16::try_from(content.max(title.len()).saturating_add(3)).unwrap_or(u16::MAX);
    let popup_width = desired.clamp(20, area.width.saturating_sub(4).max(20));
    let rows = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let popup_height = rows
        .saturating_add(2)
        .min(area.height.saturating_sub(2))
        .max(3);
    let popup_area = centered_popup(area, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title)
        .style(Style::default().bg(app.theme.background));
    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);

    frame.render_widget(Paragraph::new(lines), inner);
}

/// A two-answer confirmation's buttons, Yes first, with the answer selected
/// in `popup` drawn in reverse video. Pure.
///
/// Every confirmation draws its buttons here, from the selection the key
/// handler keeps (`controllers::selected_answer`), so the highlight is where
/// Enter will act.
fn answer_buttons(
    app: &App,
    popup: &crate::tui::Popup,
    yes: &'static str,
    no: &'static str,
) -> Line<'static> {
    let selected = Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD);
    let other = Style::default().fg(app.theme.muted);
    let yes_selected = crate::tui::controllers::selected_answer(app, popup)
        == crate::tui::controllers::Answer::Yes;
    let (yes_style, no_style) = if yes_selected {
        (selected, other)
    } else {
        (other, selected)
    };
    Line::from(vec![
        Span::raw("  "),
        Span::styled(yes, yes_style),
        Span::raw("   "),
        Span::styled(no, no_style),
    ])
}

/// The keys of a two-answer confirmation, on two lines: the letter for each
/// answer, then the keys that move and choose. Pure.
fn answer_key_lines(
    app: &App,
    yes_key: &'static str,
    yes: &'static str,
    no_key: &'static str,
    no: &'static str,
) -> [Line<'static>; 2] {
    let bold = Style::default().add_modifier(Modifier::BOLD);
    let muted = Style::default().fg(app.theme.muted);
    [
        Line::from(vec![
            Span::raw("  "),
            Span::styled(yes_key, bold),
            Span::styled(yes, muted),
            Span::raw("    "),
            Span::styled(no_key, bold),
            Span::styled(no, muted),
        ]),
        Line::from(vec![
            Span::raw("  "),
            Span::styled("Tab/arrows", bold),
            Span::styled(" move", muted),
            Span::raw("    "),
            Span::styled("Enter", bold),
            Span::styled(" chooses", muted),
        ]),
    ]
}

/// Render the "Quit sipnab?" confirmation as a centered popup overlay.
///
/// Opened by the quit key and by Esc —
/// [issue #283](https://github.com/NormB/sipnab/issues/283), where a reflexive
/// Esc ended a running capture.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Full frame area the popup is centered within.
/// * `app` - Application state (theme only).
///
/// # Side effects
/// Draws to `frame` (clearing the cells behind the popup); no state is
/// mutated.
pub(in crate::tui) fn render_quit_confirm_popup(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line<'_>> = vec![
        Line::from(""),
        Line::from(Span::styled(
            "  Are you sure you want to quit?",
            Style::default().fg(app.theme.header),
        )),
        Line::from(""),
        // Yes is preselected: the operator who asked to quit confirms with
        // Enter. Tab and the arrows move the selection to No.
        answer_buttons(app, &crate::tui::Popup::QuitConfirm, "[ Yes ]", "[ No ]"),
        Line::from(""),
    ];
    lines.extend(answer_key_lines(app, "Y", " quit", "N/Esc", " cancel"));
    lines.push(Line::from(Span::styled(
        "  Ctrl-C always quits without asking.",
        Style::default().fg(app.theme.muted),
    )));
    // Notes the operator typed and has not saved exist nowhere else, so the
    // question says what quitting costs.
    if app.notes.is_unsaved() {
        lines.push(Line::from(""));
        lines.extend(unsaved_notes_lines(app));
    }

    // Sized to what it says, for the reason spelled out in `render_name_popup`:
    // `Paragraph` truncates in silence here, and the line that would go is the
    // one naming the way out.
    let title = " Quit sipnab? ";
    let content = lines
        .iter()
        .map(ratatui::text::Line::width)
        .max()
        .unwrap_or(0);
    let desired = u16::try_from(content.max(title.len()).saturating_add(3)).unwrap_or(u16::MAX);
    let popup_width = desired.clamp(20, area.width.saturating_sub(4).max(20));
    let rows = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let popup_height = rows
        .saturating_add(2)
        .min(area.height.saturating_sub(2))
        .max(3);
    let popup_area = centered_popup(area, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title)
        .style(Style::default().bg(app.theme.background));
    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);

    frame.render_widget(Paragraph::new(lines), inner);
}

/// The question before a clear during a live capture: what would be
/// discarded, why it asks, and the two answers.
///
/// # Side effects
/// Draws to `frame` (clearing the cells behind the popup); no state is
/// mutated.
pub(in crate::tui) fn render_clear_confirm_popup(
    frame: &mut ratatui::Frame,
    area: Rect,
    app: &App,
    kind: crate::tui::ClearKind,
) {
    let summary = crate::tui::controllers::clear_summary(
        kind,
        app.dialog_store.read().len(),
        app.stream_store.read().len(),
        app.call_list.selected_rows().len(),
    );
    // The answers are the second line, straight under the question, so a
    // terminal too short for the whole popup still shows how to answer: at
    // the 6-row floor two lines are all that fit. Keep is preselected.
    let mut lines: Vec<Line<'_>> = vec![
        Line::from(Span::styled(
            format!("  {summary}"),
            Style::default().fg(app.theme.header),
        )),
        answer_buttons(
            app,
            &crate::tui::Popup::ClearConfirm(kind),
            "[ Discard ]",
            "[ Keep ]",
        ),
    ];
    lines.extend(answer_key_lines(app, "Y", " discard", "N/Esc", " keep"));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  They came from a live capture and cannot be read again.",
        Style::default().fg(app.theme.muted),
    )));

    // Sized to what it says, as `render_quit_confirm_popup` is: `Paragraph`
    // truncates in silence and the line that would go names the way out.
    let title = " Discard captured calls? ";
    let content = lines
        .iter()
        .map(ratatui::text::Line::width)
        .max()
        .unwrap_or(0);
    let desired = u16::try_from(content.max(title.len()).saturating_add(3)).unwrap_or(u16::MAX);
    let popup_width = desired.clamp(20, area.width.saturating_sub(4).max(20));
    let rows = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let popup_height = rows
        .saturating_add(2)
        .min(area.height.saturating_sub(2))
        .max(3);
    let popup_area = centered_popup(area, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title)
        .style(Style::default().bg(app.theme.background));
    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);

    frame.render_widget(Paragraph::new(lines), inner);
}

/// The offer to install the G.729 tables: the question, where the tables
/// come from, and the two answers.
///
/// # Side effects
/// Draws to `frame` (clearing the cells behind the popup); no state is
/// mutated.
pub(in crate::tui) fn render_g729_install_popup(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let muted = Style::default().fg(app.theme.muted);
    let mut lines: Vec<Line<'_>> = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("  {}", crate::tui::controllers::g729_offer::QUESTION),
            Style::default().fg(app.theme.header),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "  sipnab ships no ITU-T table values. Yes downloads the ITU-T G.729",
            muted,
        )),
        Line::from(Span::styled(
            "  package, checks its sha256, keeps only the codebook values, and",
            muted,
        )),
        Line::from(Span::styled(
            "  deletes the download, as `sipnab g729 install` does.",
            muted,
        )),
        Line::from(""),
        answer_buttons(
            app,
            &crate::tui::Popup::G729Install,
            "[ Download ]",
            "[ Not now ]",
        ),
        Line::from(""),
    ];
    lines.extend(answer_key_lines(app, "Y", " download", "N/Esc", " not now"));
    let title = " G.729 decoder tables ";
    let content = lines
        .iter()
        .map(ratatui::text::Line::width)
        .max()
        .unwrap_or(0);
    let desired = u16::try_from(content.max(title.len()).saturating_add(3)).unwrap_or(u16::MAX);
    let popup_width = desired.clamp(20, area.width.saturating_sub(4).max(20));
    let rows = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let popup_height = rows
        .saturating_add(2)
        .min(area.height.saturating_sub(2))
        .max(3);
    let popup_area = centered_popup(area, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title)
        .style(Style::default().bg(app.theme.background));
    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);
    frame.render_widget(Paragraph::new(lines), inner);
}

/// The command line `Y` copied, wrapped to the popup's width, with the keys
/// that close it.
///
/// # Side effects
/// Draws to `frame` (clearing the cells behind the popup); no state is
/// mutated.
pub(in crate::tui) fn render_command_line_popup(
    frame: &mut ratatui::Frame,
    area: Rect,
    command: &str,
    theme: &Theme,
) {
    // As wide as an 80-column terminal allows, so a typical command fits on
    // one or two rows; one column of margin inside each border.
    let popup_width = area.width.saturating_sub(4).clamp(1, 76);
    let text_width = usize::from(popup_width.saturating_sub(4)).max(1);
    // Wrapped at a fixed width, not at spaces: every character is drawn,
    // spaces at a row's end included, so the rows read back as the command.
    let chars: Vec<char> = command.chars().collect();
    let mut lines: Vec<Line<'_>> = chars
        .chunks(text_width)
        .map(|chunk| {
            Line::from(Span::styled(
                format!(" {}", chunk.iter().collect::<String>()),
                Style::default().fg(theme.foreground),
            ))
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(" Esc/Enter", Style::default().add_modifier(Modifier::BOLD)),
        Span::styled(
            " close \u{b7} the status line reports the copy",
            Style::default().fg(theme.muted),
        ),
    ]));
    let rows = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let popup_height = rows.saturating_add(2).min(area.height);
    let popup_area = centered_popup(area, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Command line ")
        .style(Style::default().bg(theme.background));
    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);
    frame.render_widget(Paragraph::new(lines), inner);
}

/// The two lines that say operator notes are not saved, shared by the quit
/// confirmation and the capture-swap question.
fn unsaved_notes_lines(app: &App) -> [Line<'static>; 2] {
    [
        Line::from(Span::styled(
            format!(
                "  {} {} not saved to a notes file.",
                crate::tui::count_noun(app.notes.len(), "operator note", "operator notes"),
                if app.notes.len() == 1 { "is" } else { "are" }
            ),
            Style::default().fg(app.theme.warning),
        )),
        Line::from(Span::styled(
            "  F2, then the NOTES format, saves them.",
            Style::default().fg(app.theme.muted),
        )),
    ]
}

/// The centered area a popup of `lines` under `title` needs inside `area`.
fn sized_popup_area(area: Rect, title: &str, lines: &[Line<'_>]) -> Rect {
    let content = lines
        .iter()
        .map(ratatui::text::Line::width)
        .max()
        .unwrap_or(0);
    let desired = u16::try_from(content.max(title.len()).saturating_add(3)).unwrap_or(u16::MAX);
    let popup_width = desired.clamp(20, area.width.saturating_sub(4).max(20));
    let rows = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let popup_height = rows
        .saturating_add(2)
        .min(area.height.saturating_sub(2))
        .max(3);
    centered_popup(area, popup_width, popup_height)
}

/// Draw the border, `title` and `lines` of a popup into `popup_area`, which
/// the caller has already cleared.
fn draw_popup_body(
    frame: &mut ratatui::Frame,
    popup_area: Rect,
    app: &App,
    title: &str,
    lines: Vec<Line<'_>>,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title.to_string())
        .style(Style::default().bg(app.theme.background));
    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);
    frame.render_widget(Paragraph::new(lines), inner);
}

/// Render the operator-note editor: the line being typed, what Enter and Esc
/// do, and that a note is the operator's and not sipnab's analysis.
pub(in crate::tui) fn render_note_editor_popup(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let Some(state) = app.note_editor.as_ref() else {
        return;
    };
    let mut editor_line = state.editor.line(Style::default().fg(app.theme.foreground));
    editor_line.spans.insert(0, Span::raw("  "));
    let lines = vec![
        Line::from(""),
        editor_line,
        Line::from(""),
        Line::from(Span::styled(
            "  Enter keeps it · an empty note removes it · Esc cancels",
            Style::default().fg(app.theme.muted),
        )),
        Line::from(Span::styled(
            "  Yours, not analysis: it goes into PCAP-NG saves and the NOTES file.",
            Style::default().fg(app.theme.muted),
        )),
    ];
    let title = " Operator note ";
    let popup_area = sized_popup_area(area, title, &lines);
    frame.render_widget(Clear, popup_area);
    draw_popup_body(frame, popup_area, app, title, lines);
}

/// Render the archive password popup: archive, member, attempt, and the
/// entry, masked one dot per character unless Ctrl-R revealed it.
pub(in crate::tui) fn render_archive_password_popup(
    frame: &mut ratatui::Frame,
    area: Rect,
    app: &App,
) {
    #[cfg(feature = "archive")]
    {
        let Some(entry) = app.archive_entry.as_ref() else {
            return;
        };
        let req = entry.request();
        let muted = Style::default().fg(app.theme.muted);
        let mut lines = vec![
            Line::from(""),
            Line::from(format!("  Archive: {}", req.archive)),
            Line::from(format!("  Member:  {}", req.member)),
            Line::from(Span::styled(
                format!("  Attempt {} of {}", req.attempt, req.of),
                muted,
            )),
        ];
        if req.after_wrong {
            lines.push(Line::from(Span::styled(
                "  Wrong password",
                Style::default().fg(app.theme.bad),
            )));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(format!("  Password: {}", entry.field())));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  Enter tries it · Esc skips this archive · Ctrl-R reveals · Ctrl-U clears",
            muted,
        )));
        let title = entry.title();
        let popup_area = sized_popup_area(area, title, &lines);
        frame.render_widget(Clear, popup_area);
        draw_popup_body(frame, popup_area, app, title, lines);
    }
    #[cfg(not(feature = "archive"))]
    let _ = (frame, area, app);
}

/// Render the question a capture swap asks while notes are not saved.
pub(in crate::tui) fn render_unsaved_notes_popup(
    frame: &mut ratatui::Frame,
    area: Rect,
    app: &App,
) {
    let [count, how] = unsaved_notes_lines(app);
    let mut lines = vec![
        Line::from(""),
        count,
        Line::from(Span::styled(
            "  They are about this capture's frames: opening another drops them.",
            Style::default().fg(app.theme.header),
        )),
        how,
        Line::from(""),
        answer_buttons(
            app,
            &crate::tui::Popup::UnsavedNotes,
            "[ Open anyway ]",
            "[ Keep this capture ]",
        ),
        Line::from(""),
    ];
    lines.extend(answer_key_lines(
        app,
        "Y",
        " open anyway",
        "N/Esc",
        " keep this capture",
    ));
    let title = " Unsaved notes ";
    let popup_area = sized_popup_area(area, title, &lines);
    frame.render_widget(Clear, popup_area);
    draw_popup_body(frame, popup_area, app, title, lines);
}

/// Render the file-open dialog as a centered popup overlay.
///
/// Two modes: a directory browser (default) that lists subdirectories and
/// pcap/pcapng/cap files, or a manual-path text input (toggled with Tab);
/// the active mode's body renderer is dispatched from here.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Full frame area the popup is centered within.
/// * `app` - Application state (file-open dialog state, theme).
///
/// # Side effects
/// Draws to `frame` (clearing the cells behind the popup); no state is
/// mutated.
pub(in crate::tui) fn render_file_open_popup(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let popup_width = 80.min(area.width.saturating_sub(4));
    let popup_height = 22.min(area.height.saturating_sub(2));
    let popup_area = centered_popup(area, popup_width, popup_height);

    frame.render_widget(Clear, popup_area);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Open capture file ")
        .style(Style::default().bg(app.theme.background));

    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);

    if app.file_open.manual_mode {
        render_file_open_manual(frame, inner, app);
    } else {
        render_file_open_browser(frame, inner, app);
    }
}

/// Word-wrap `text` to `width` columns (best-effort, on whitespace). Used for
/// the file-browser error message, since the dialog Paragraph does not wrap.
/// Returns at least one (possibly empty) line; a zero `width` returns the
/// text unwrapped. Pure.
fn wrap_to_width(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![text.to_string()];
    }
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if cur.is_empty() {
            cur.push_str(word);
        } else if cur.chars().count() + 1 + word.chars().count() <= width {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(std::mem::take(&mut cur));
            cur.push_str(word);
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Render the directory-browser variant of the Open dialog: current
/// directory, filter line, the scrolled entry list (or an error / empty
/// notice) and the controls footer pinned to the bottom.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `inner` - The popup's inner area (inside the border block).
/// * `app` - Application state (file-open dialog state, theme).
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_file_open_browser(frame: &mut ratatui::Frame, inner: Rect, app: &App) {
    let header = format!("  Dir: {}", app.file_open.dir.display());
    let filter_label = if app.file_open.filter.is_empty() {
        "  (type to filter — Backspace: up dir  Tab: type path)".to_string()
    } else {
        format!("  Filter: {}", app.file_open.filter)
    };

    let mut lines: Vec<Line<'_>> = Vec::with_capacity(inner.height as usize);
    lines.push(Line::from(Span::styled(
        header,
        Style::default()
            .fg(app.theme.header)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        filter_label,
        Style::default().fg(app.theme.muted),
    )));
    lines.push(Line::from(""));

    // If the directory couldn't be read, show why (e.g. privileges dropped to
    // 'nobody' under sudo) instead of a blank list.
    if let Some(err) = &app.file_open.error {
        let wrap_width = (inner.width as usize).saturating_sub(4).max(10);
        for chunk in wrap_to_width(err, wrap_width) {
            lines.push(Line::from(Span::styled(
                format!("  {chunk}"),
                Style::default()
                    .fg(app.theme.bad)
                    .add_modifier(Modifier::BOLD),
            )));
        }
        lines.push(Line::from(""));
    }

    let list_rows = (inner.height as usize).saturating_sub(5);
    if app.file_open.entries.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no matching pcap files)",
            Style::default().fg(app.theme.muted),
        )));
    } else {
        let scroll_offset = app
            .file_open
            .selected
            .saturating_sub(list_rows.saturating_sub(1));
        for (idx, entry) in app
            .file_open
            .entries
            .iter()
            .enumerate()
            .skip(scroll_offset)
            .take(list_rows)
        {
            let selected = idx == app.file_open.selected;
            let prefix = if entry.is_dir { "  [DIR] " } else { "        " };
            let style = if selected {
                selected_item_style(&app.theme)
            } else if entry.is_dir {
                Style::default()
                    .fg(app.theme.accent)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(app.theme.foreground)
            };
            let pad_to = (inner.width as usize).saturating_sub(prefix.len());
            let display = format!("{:<width$}", entry.name, width = pad_to);
            lines.push(Line::from(vec![
                Span::styled(prefix, style),
                Span::styled(display, style),
            ]));
        }
    }

    // Pad so the footer sits at the bottom
    while lines.len() + 1 < inner.height as usize {
        lines.push(Line::from(""));
    }

    lines.push(Line::from(vec![
        Span::styled(
            "  [Enter]",
            Style::default()
                .fg(app.theme.good)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Open/Cd  "),
        Span::styled(
            "[\u{21E7}\u{21E9}]",
            Style::default()
                .fg(app.theme.header)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Nav  "),
        Span::styled(
            "[Backspace]",
            Style::default()
                .fg(app.theme.header)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Up  "),
        Span::styled(
            "[Tab]",
            Style::default()
                .fg(app.theme.header)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Path  "),
        Span::styled(
            "[Esc]",
            Style::default()
                .fg(app.theme.warning)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Cancel"),
    ]));

    let visible_lines: Vec<Line<'_>> = lines.into_iter().take(inner.height as usize).collect();
    let para = Paragraph::new(visible_lines).style(Style::default().bg(app.theme.background));
    frame.render_widget(para, inner);
}

/// Render the manual path-input variant of the Open dialog: the editable
/// path with a block cursor, the supported-extensions hint and the
/// controls line.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `inner` - The popup's inner area (inside the border block).
/// * `app` - Application state (file-open dialog state, theme).
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_file_open_manual(frame: &mut ratatui::Frame, inner: Rect, app: &App) {
    let path_spans = path_with_cursor_spans(
        "  Path: ",
        &app.file_open.path,
        app.file_open.cursor,
        &app.theme,
    );

    let lines: Vec<Line<'_>> = vec![
        Line::from(""),
        Line::from(path_spans),
        Line::from(""),
        Line::from(Span::styled(
            "  Supports .pcap, .pcapng, .cap files (~ expands to $HOME)",
            Style::default().fg(app.theme.muted),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "  [Enter]",
                Style::default()
                    .fg(app.theme.good)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Open  "),
            Span::styled(
                "[Tab]",
                Style::default()
                    .fg(app.theme.header)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Browse  "),
            Span::styled(
                "[Esc]",
                Style::default()
                    .fg(app.theme.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Cancel"),
        ]),
    ];

    let visible_lines: Vec<Line<'_>> = lines.into_iter().take(inner.height as usize).collect();
    let para = Paragraph::new(visible_lines).style(Style::default().bg(app.theme.background));
    frame.render_widget(para, inner);
}

/// State for a single filter text input field.
pub(in crate::tui) struct FilterTextField<'a> {
    /// Label painted before the bracketed field (e.g. "  From user:       ").
    label: &'a str,
    /// Muted example shown while the field is empty (the format it wants);
    /// empty for none.
    placeholder: &'a str,
    /// Current text content of the field.
    value: &'a str,
    /// Total field width in columns, brackets included.
    field_width: u16,
    /// Whether this field has keyboard focus (shows the block cursor).
    focused: bool,
    /// Cursor position within `value` (bytes); only used when focused.
    cursor_pos: usize,
}

/// Render a text input field with cursor for the filter dialog.
///
/// Paints: `label [content_with_cursor_________________]`
/// The field content is rendered with a block cursor at `cursor_pos` when focused.
///
/// # Arguments
/// * `buf` - Buffer to paint into directly.
/// * `x` - Column of the label's first character.
/// * `y` - Row to paint on.
/// * `field` - Field label, value, width, focus and cursor state.
/// * `theme` - Color theme for label/bracket/content styling.
///
/// # Side effects
/// Writes cells into `buf` only; no state is mutated.
pub(in crate::tui) fn render_filter_text_field(
    buf: &mut ratatui::buffer::Buffer,
    x: u16,
    y: u16,
    field: &FilterTextField<'_>,
    theme: &Theme,
) {
    // The field is handed a buffer and a position, not an area, so its only
    // honest bound is the buffer itself. Copied before the mutable borrow.
    let bounds = buf.area;
    let label = field.label;
    let value = field.value;
    let field_width = field.field_width;
    let focused = field.focused;
    let cursor_pos = field.cursor_pos;
    // Scrolled so the cursor cell stays inside the brackets while the text
    // runs past them; an unfocused field shows its start.
    let inner_width = field_width.saturating_sub(2) as usize; // subtract brackets
    let (value, cursor_pos) = if focused {
        let start = field_scroll_start(value, cursor_pos, inner_width);
        (&value[start..], cursor_pos.saturating_sub(start))
    } else {
        (value, cursor_pos)
    };
    let label_style = Style::default().fg(theme.header);
    let bracket_style = if focused {
        Style::default().fg(theme.foreground)
    } else {
        Style::default().fg(theme.muted)
    };

    // Paint label
    let label_area = Rect::new(x, y, label.len() as u16, 1);
    set_string_clipped(buf, bounds, label_area.x, label_area.y, label, label_style);

    // Paint opening bracket
    let field_x = x + label.len() as u16;
    set_string_clipped(buf, bounds, field_x, y, "[", bracket_style);

    // Paint field content with cursor. All byte offsets below are kept on
    // char boundaries so no slice can split a multibyte UTF-8 sequence.
    let content_x = field_x + 1;
    // On a very narrow field the bracket pair alone can exceed the width;
    // saturating keeps `inner_width` (above) at 0 instead of underflowing
    // (which panics in debug builds and wraps to a huge value in release).
    let cursor = crate::text::floor_char_boundary(value, cursor_pos);
    // End of the display window, backed up to a boundary.
    let visible_end = crate::text::floor_char_boundary(value, inner_width);

    if focused {
        // Before cursor (clipped to the visible window)
        let before = &value[..cursor.min(visible_end)];
        set_string_clipped(
            buf,
            bounds,
            content_x,
            y,
            before,
            Style::default()
                .fg(theme.foreground)
                .add_modifier(Modifier::BOLD),
        );
        // Cursor cell: the whole char under the cursor, or a trailing space.
        let cursor_end = match value[cursor..].chars().next() {
            Some(c) => cursor + c.len_utf8(),
            None => cursor,
        };
        let cursor_char = if cursor < value.len() {
            &value[cursor..cursor_end]
        } else {
            " "
        };
        set_string_clipped(
            buf,
            bounds,
            content_x + cursor as u16,
            y,
            cursor_char,
            cursor_style(theme),
        );
        // After cursor (clipped; the window may end before the cursor does)
        if cursor_end < visible_end {
            let after = &value[cursor_end..visible_end];
            set_string_clipped(
                buf,
                bounds,
                content_x + cursor_end as u16,
                y,
                after,
                Style::default()
                    .fg(theme.foreground)
                    .add_modifier(Modifier::BOLD),
            );
        }
        // Fill remaining with spaces
        let filled = value.len().max(cursor + 1).min(inner_width);
        if filled < inner_width {
            let pad = " ".repeat(inner_width - filled);
            set_string_clipped(
                buf,
                bounds,
                content_x + filled as u16,
                y,
                &pad,
                Style::default(),
            );
        }
    } else {
        // Not focused: just show value dimmed
        let display = &value[..visible_end];
        set_string_clipped(
            buf,
            bounds,
            content_x,
            y,
            display,
            Style::default().fg(theme.foreground),
        );
        // Fill remaining
        if display.len() < inner_width {
            let pad = " ".repeat(inner_width - display.len());
            set_string_clipped(
                buf,
                bounds,
                content_x + display.len() as u16,
                y,
                &pad,
                Style::default(),
            );
        }
    }

    // The placeholder: a muted example of what the field wants, drawn only
    // while it is empty, after the cursor cell when focused so the cursor
    // stays where typing will land.
    if value.is_empty() && !field.placeholder.is_empty() {
        let offset = usize::from(focused);
        let room = inner_width.saturating_sub(offset);
        let shown: String = field.placeholder.chars().take(room).collect();
        set_string_clipped(
            buf,
            bounds,
            content_x + offset as u16,
            y,
            &shown,
            Style::default().fg(theme.muted),
        );
    }

    // Closing bracket (saturating so a zero-width field cannot underflow)
    set_string_clipped(
        buf,
        bounds,
        field_x + field_width.saturating_sub(1),
        y,
        "]",
        bracket_style,
    );
}

/// The byte offset a focused text field's window starts at, so the cursor
/// cell is the last cell inside the brackets at most.
///
/// The field paints one byte per column, so the window is measured in bytes
/// and moved forward to a char boundary.
///
/// # Arguments
/// * `value` - The field's text.
/// * `cursor` - The cursor's byte offset in `value`.
/// * `inner_width` - Columns between the brackets.
///
/// # Returns
/// `0` while the cursor fits; otherwise the first byte that keeps it in view.
fn field_scroll_start(value: &str, cursor: usize, inner_width: usize) -> usize {
    let cursor = crate::text::floor_char_boundary(value, cursor);
    if inner_width == 0 || cursor < inner_width {
        return 0;
    }
    let mut start = cursor + 1 - inner_width;
    // `cursor` is itself a boundary, so this stops at or before it.
    while !value.is_char_boundary(start) {
        start += 1;
    }
    start
}

/// Render the filter dialog as a centered popup overlay.
///
/// Layout, drawn to scale at the fixed 76-column by 23-row popup size set
/// below, so every column stop in the figure is the one the code paints:
///
/// ```text
/// +- Filter -----------------------------------------------------------------+
/// |  From user:       [                                                   ]  |
/// |  To user:         [                                                   ]  |
/// |  Source IP:       [                                                   ]  |
/// |  Destination IP:  [                                                   ]  |
/// |  Text in message: [                                                   ]  |
/// |  Header:          [Name: text                                         ]  |
/// |  After:           [2026-07-07T08:00:00Z                               ]  |
/// |  Before:          [2026-07-07T09:00:00Z                               ]  |
/// |  Named filter:    [none in [filters]                                  ]  |
/// |  Expression:      [any --filter expression                            ]  |
/// |  ──────────────────────────────────────────────────────────────────────  |
/// |  All       [ ]                                                           |
/// |  REGISTER  [*]                       OPTIONS   [ ]                       |
/// |  INVITE    [*]                       PUBLISH   [ ]                       |
/// |  SUBSCRIBE [ ]                       MESSAGE   [ ]                       |
/// |  NOTIFY    [ ]                       REFER     [ ]                       |
/// |  INFO      [ ]                       UPDATE    [ ]                       |
/// |     [ Filter ]                           [ Cancel ]                      |
/// |  (the headline of a refusal appears here)                                |
/// |  Tab move · Enter apply · Esc cancel                                     |
/// |  (the parser's hint line, when it has one, appears here)                 |
/// +--------------------------------------------------------------------------+
/// ```
///
/// The method grid is filled a row at a time, left cell then right, in
/// `FILTER_METHODS` order. The `All` master checkbox sits above the grid it
/// governs and shows checked only while every method is checked, so the
/// mixed selection drawn here leaves it clear; by default every method is
/// checked and every marker reads `[*]`. The two refusal rows appear only
/// when Enter refuses the typed values; the headline is prefixed with a
/// warning sign. A saved notice or a headline wider than the dialog wraps:
/// the key line moves down into the hint row, and rows beyond that come
/// from the buttons' row and then the method grid, never from the
/// separator or the fields.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Full frame area the popup is centered within.
/// * `state` - Filter dialog state (field texts, focus, checkboxes, error).
/// * `theme` - Color theme for all styling.
///
/// # Side effects
/// Draws to `frame` (clearing the cells behind the popup) via direct
/// buffer painting; no state is mutated. A parse error is shown inline
/// below the buttons.
pub(in crate::tui) fn render_filter_popup(
    frame: &mut ratatui::Frame,
    area: Rect,
    state: &FilterDialogState,
    theme: &Theme,
) {
    // 76 columns, inside an 80-column terminal: the Expression field holds a
    // whole Filter DSL expression, so its brackets get 51 columns.
    let popup_width: u16 = 76;
    // Three rows taller than the five-field original: `Header` is text field
    // six, the `After`/`Before` time bounds are seven and eight, `Named
    // filter` is nine and `Expression` ten. The fourth field row took the
    // blank row that used to sit above the first field, and the fifth the
    // blank row above the buttons, rather than rows of height, so the popup
    // still leaves the key-hint line visible on an 80x24 terminal.
    let popup_height: u16 = 23;
    let popup_area = centered_popup(area, popup_width, popup_height);

    // Clear the area behind the popup
    frame.render_widget(Clear, popup_area);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Filter ")
        .style(Style::default().bg(theme.background));

    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);

    let buf = frame.buffer_mut();
    let ix = inner.x;
    let iy = inner.y;
    let iw = inner.width;

    // ── Text input fields ──────────────────────────────────────────
    // Each label says what its field is matched against (see
    // `FilterDialogState::build_filter_expression`): From/To match the URI's
    // user part, Source/Destination the IP, and the text field greps every
    // SIP message of the call. Header takes `Name: text` (or a bare name),
    // and After/Before take an RFC 3339 timestamp, so those three show an
    // example while empty.
    let labels = [
        "  From user:       ",
        "  To user:         ",
        "  Source IP:       ",
        "  Destination IP:  ",
        "  Text in message: ",
        "  Header:          ",
        "  After:           ",
        "  Before:          ",
        "  Named filter:    ",
        "  Expression:      ",
    ];
    // While empty, the Named field lists what the run's [filters] defines.
    let named_hint = if state.known_names.is_empty() {
        "none in [filters]".to_owned()
    } else {
        state.known_names.join(", ")
    };
    let placeholders = [
        "",
        "",
        "",
        "",
        "",
        "Name: text",
        "2026-07-07T08:00:00Z",
        "2026-07-07T09:00:00Z",
        named_hint.as_str(),
        "any --filter expression",
    ];
    let field_width = iw.saturating_sub(labels[0].len() as u16 + 2); // +2 for margin

    for (i, label) in labels.iter().enumerate() {
        let focused = state.focused_field == i;
        let cursor = if focused { state.cursor_pos } else { 0 };
        render_filter_text_field(
            buf,
            ix,
            iy + i as u16,
            &FilterTextField {
                label,
                value: state.text_field(i),
                field_width,
                focused,
                cursor_pos: cursor,
                placeholder: placeholders[i],
            },
            theme,
        );
    }

    // ── Separator line ─────────────────────────────────────────────
    let sep_y = iy + labels.len() as u16;
    // Saturating: on a sub-6-column popup the 4-column margin exceeds `iw`
    // and a plain `iw - 4` would underflow (debug panic / release wrap).
    let sep = "\u{2500}".repeat(iw.saturating_sub(4) as usize);
    set_string_clipped(
        buf,
        inner,
        ix + 2,
        sep_y,
        &sep,
        Style::default().fg(theme.muted),
    );

    // ── Field help (F1) in place of the boxes, buttons and hints ──
    // The dialog has no free row, so the help takes the rows below the
    // fields while it is shown; the fields stay visible and editable.
    if state.show_help {
        let muted = Style::default().fg(theme.muted);
        let room = usize::from(iw.saturating_sub(4));
        let heading: String = "Filter DSL \u{b7} F1 or Esc closes this help"
            .chars()
            .take(room)
            .collect();
        set_string_clipped(buf, inner, ix + 2, sep_y + 1, &heading, muted);
        let style = Style::default().fg(theme.foreground);
        for (row, line) in
            (sep_y + 2..inner.y + inner.height).zip(crate::tui::filter_help::field_help_lines(room))
        {
            set_string_clipped(buf, inner, ix + 2, row, &line, style);
        }
        return;
    }

    // ── Session-only note (F2 could not write a file), in the same rows ──
    if let Some(note) = &state.session_note {
        let room = iw.saturating_sub(4);
        let heading: String = "F3 copies the entry \u{b7} Esc closes this note"
            .chars()
            .take(usize::from(room))
            .collect();
        set_string_clipped(
            buf,
            inner,
            ix + 2,
            sep_y + 1,
            &heading,
            Style::default().fg(theme.muted),
        );
        let rows = note
            .lines
            .iter()
            .flat_map(|line| crate::tui::render::wrap_to_width(line, room));
        let style = Style::default().fg(theme.warning);
        for (row, line) in (sep_y + 2..inner.y + inner.height).zip(rows) {
            set_string_clipped(buf, inner, ix + 2, row, &line, style);
        }
        return;
    }

    // ── "All" master checkbox — ABOVE the method grid it governs ──
    let all_y = sep_y + 1;
    let cb_y = all_y + 1;
    let btn_y = cb_y + 5;
    // The message (a saved notice, or a refusal's headline), the key line
    // and a refusal's hint, laid out first: a message longer than its row
    // takes the rows above it, which the grid and buttons then leave.
    let room = iw.saturating_sub(4);
    let message = match (&state.notice, &state.error) {
        (_, Some(err)) => Some(format!(
            "\u{26a0} {}",
            err.lines().next().unwrap_or_default()
        )),
        (Some(notice), None) => Some(notice.clone()),
        (None, None) => None,
    };
    let hint = state
        .error
        .as_deref()
        .and_then(|err| err.lines().find(|l| l.starts_with("hint:")));
    let keys = filter_key_line(state.save_name.as_deref(), room);
    let rows = filter_bottom_rows(
        message.as_deref(),
        hint,
        &keys,
        room,
        all_y,
        btn_y + 1,
        inner.y + inner.height,
    );
    let free = |y: u16| y < rows.top;
    let col1_x = ix + 2;
    let col2_x = ix + (iw / 2) + 1;
    let all_focused = state.focused_field == ALL_METHODS_IDX;
    let all_marker = if state.all_methods_checked() {
        "[*]"
    } else {
        "[ ]"
    };
    let all_style = if all_focused {
        Style::default()
            .fg(theme.selected)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.foreground)
    };
    if free(all_y) {
        set_string_clipped(
            buf,
            inner,
            col1_x,
            all_y,
            format!("{:<10}", "All"),
            all_style,
        );
        set_string_clipped(buf, inner, col1_x + 10, all_y, all_marker, all_style);
    }

    // ── Method checkboxes (two columns, 5 rows) ───────────────────
    for row in (0..5u16).filter(|row| free(cb_y + row)) {
        let left_idx = (row * 2) as usize;
        let right_idx = left_idx + 1;

        // Left column
        if left_idx < FILTER_METHODS.len() {
            let method = FILTER_METHODS[left_idx];
            let checked = state.methods[left_idx];
            let focused = state.focused_field == METHOD_CHECKBOX_BASE + left_idx;
            let marker = if checked { "[*]" } else { "[ ]" };
            let name = format!("{:<10}", method);
            let style = if focused {
                Style::default()
                    .fg(theme.selected)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.foreground)
            };
            set_string_clipped(buf, inner, col1_x, cb_y + row, &name, style);
            set_string_clipped(buf, inner, col1_x + 10, cb_y + row, marker, style);
        }

        // Right column
        if right_idx < FILTER_METHODS.len() {
            let method = FILTER_METHODS[right_idx];
            let checked = state.methods[right_idx];
            let focused = state.focused_field == METHOD_CHECKBOX_BASE + right_idx;
            let marker = if checked { "[*]" } else { "[ ]" };
            let name = format!("{:<10}", method);
            let style = if focused {
                Style::default()
                    .fg(theme.selected)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.foreground)
            };
            set_string_clipped(buf, inner, col2_x, cb_y + row, &name, style);
            set_string_clipped(buf, inner, col2_x + 10, cb_y + row, marker, style);
        }
    }

    // ── Buttons ────────────────────────────────────────────────────
    let filter_focused = state.focused_field == FILTER_BUTTON_IDX;
    let cancel_focused = state.focused_field == CANCEL_BUTTON_IDX;

    let filter_style = if filter_focused {
        Style::default().fg(theme.good).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.foreground)
    };
    let cancel_style = if cancel_focused {
        Style::default()
            .fg(theme.warning)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.foreground)
    };

    let btn_col1 = ix + 5;
    let btn_col2 = ix + iw / 2 + 5;
    if free(btn_y) {
        set_string_clipped(buf, inner, btn_col1, btn_y, "[ Filter ]", filter_style);
        set_string_clipped(buf, inner, btn_col2, btn_y, "[ Cancel ]", cancel_style);
    }

    // ── The message: a saved notice, or a refusal's headline ───────
    // A parser message spans several lines (headline, echo, caret, hint,
    // operator list). The headline goes above the key hint and the parser's
    // `hint:` line, when it has one, below it; the cursor in the field marks
    // the place, so the echo and caret are not repeated here. A message
    // wider than the dialog wraps, so the saved path and the whole advice
    // can be read.
    let message_style = if state.error.is_some() {
        Style::default().fg(theme.warning)
    } else {
        Style::default().fg(theme.good)
    };
    for (y, line) in (rows.top..).zip(&rows.message) {
        set_string_clipped(buf, inner, ix + 2, y, line, message_style);
    }
    // A button a user can SEE is not a key they can PRESS. `Esc` has always
    // canceled this dialog and it was never written down, so the only way to
    // learn it was to guess -- the same defect as a hint truncated off the
    // right edge, and indistinguishable from one at the keyboard.
    // While the F2 prompt is open its line takes the key line's place: the
    // dialog's other keys wait for it, so their hints would misdescribe them.
    // On a narrow dialog the line wraps between keys (`key_rows`), so every
    // key stays readable.
    let key_style = Style::default().fg(if state.save_name.is_some() {
        theme.foreground
    } else {
        theme.muted
    });
    draw_filter_key_rows(buf, inner, ix + 2, &rows, key_style, theme);
}

/// Draw the filter dialog's key rows from `rows.key_y()`, then the hint
/// below them, at column `x`.
fn draw_filter_key_rows(
    buf: &mut ratatui::buffer::Buffer,
    inner: Rect,
    x: u16,
    rows: &FilterBottomRows,
    key_style: Style,
    theme: &Theme,
) {
    for (y, line) in (rows.key_y()..).zip(&rows.keys) {
        set_string_clipped(buf, inner, x, y, line, key_style);
    }
    if let Some(hint) = &rows.hint {
        set_string_clipped(
            buf,
            inner,
            x,
            rows.hint_y(),
            hint,
            Style::default().fg(theme.warning),
        );
    }
}

/// The filter dialog's key line, `room` columns wide: the "Save as"
/// prompt while it is open, else the dialog's keys.
fn filter_key_line(save_name: Option<&str>, room: u16) -> String {
    match save_name {
        Some(name) => format!(
            "{}{HINT_SEPARATOR}Enter save{HINT_SEPARATOR}Esc back",
            save_field(name, room)
        ),
        None => "Tab move \u{b7} Enter apply \u{b7} Esc cancel \u{b7} F1 fields \u{b7} F2 save"
            .to_owned(),
    }
}

/// The separator between the keys of the filter dialog's key line.
const HINT_SEPARATOR: &str = " \u{b7} ";

/// The filter dialog's key line laid out in rows `room` columns wide. The
/// line breaks only between keys, so no key is cut in two; a key wider than
/// a whole row is cut with an ellipsis. Always at least one row. Pure.
fn key_rows(keys: &str, room: u16) -> Vec<String> {
    use unicode_width::UnicodeWidthStr as _;
    let room = usize::from(room);
    let mut rows: Vec<String> = Vec::new();
    for key in keys.split(HINT_SEPARATOR) {
        let key = if key.width() > room {
            with_ellipsis(key, room)
        } else {
            key.to_owned()
        };
        match rows.last_mut() {
            Some(row) if row.width() + HINT_SEPARATOR.width() + key.width() <= room => {
                row.push_str(HINT_SEPARATOR);
                row.push_str(&key);
            }
            _ => rows.push(key),
        }
    }
    if rows.is_empty() {
        rows.push(String::new());
    }
    rows
}

/// The "Save as" field for `name`, at most `room` columns wide. A name too
/// long for the row keeps its end, where the cursor is, and an ellipsis
/// takes the place of its start. Pure.
fn save_field(name: &str, room: u16) -> String {
    use unicode_width::{UnicodeWidthChar as _, UnicodeWidthStr as _};
    const PREFIX: &str = "Save as: @";
    const CURSOR: &str = "\u{2581}";
    let whole = format!("{PREFIX}{name}{CURSOR}");
    let room = usize::from(room);
    if whole.width() <= room {
        return whole;
    }
    let mut left = room.saturating_sub(PREFIX.width() + 1 + CURSOR.width());
    let mut tail: Vec<char> = Vec::new();
    for ch in name.chars().rev() {
        let w = ch.width().unwrap_or(0);
        if w > left {
            break;
        }
        left -= w;
        tail.push(ch);
    }
    let tail: String = tail.into_iter().rev().collect();
    format!("{PREFIX}\u{2026}{tail}{CURSOR}")
}

/// Where the filter dialog's bottom rows go: the message rows from `top`,
/// then the key line, then the hint.
#[derive(Debug, PartialEq, Eq)]
struct FilterBottomRows {
    /// The first row: the message's, or the empty row above the key line.
    top: u16,
    /// The message, one entry per row; empty when there is none.
    message: Vec<String>,
    /// A refusal's `hint:` line, cut to the row.
    hint: Option<String>,
    /// The key line (or the "Save as" prompt), one entry per row.
    keys: Vec<String>,
}

impl FilterBottomRows {
    /// The key line's first row: below the message, or below its empty row.
    fn key_y(&self) -> u16 {
        let rows = u16::try_from(self.message.len().max(1)).unwrap_or(u16::MAX);
        self.top.saturating_add(rows)
    }

    /// The hint's row: below the key line's last row.
    fn hint_y(&self) -> u16 {
        let rows = u16::try_from(self.keys.len()).unwrap_or(u16::MAX);
        self.key_y().saturating_add(rows)
    }
}

/// Lay out the filter dialog's message, key line `keys` and hint in rows
/// `first..bottom` (`first` the row below the separator), `room` columns
/// wide. The key line wraps between keys (`key_rows`). The message wraps;
/// with the key rows and the hint it keeps the rows from `natural`, below
/// the buttons, when they fit there, and else takes the rows above as it
/// needs, never above `first`; when even those are too few, the hint is
/// left out and the last message row ends with an ellipsis. The key line is
/// always placed. Pure.
fn filter_bottom_rows(
    message: Option<&str>,
    hint: Option<&str>,
    keys: &str,
    room: u16,
    first: u16,
    natural: u16,
    bottom: u16,
) -> FilterBottomRows {
    let cut = |line: &str| -> String { line.chars().take(usize::from(room)).collect() };
    let mut lines: Vec<String> = message
        .map_or_else(Vec::new, |m| crate::tui::render::wrap_to_width(m, room))
        .iter()
        .map(|line| cut(line))
        .collect();
    let mut hint = hint.map(cut);
    let span = usize::from(bottom.saturating_sub(first));
    let mut keys = key_rows(keys, room);
    keys.truncate(span.saturating_sub(1).max(1));
    // Rows the message (or its empty row), the key rows and the hint take.
    let height = |lines: usize, hint: bool| lines.max(1) + keys.len() + usize::from(hint);
    if height(lines.len(), hint.is_some()) > span {
        hint = None;
    }
    let keep = span.saturating_sub(keys.len()).max(1);
    if lines.len() > keep {
        lines.truncate(keep);
        if let Some(last) = lines.last_mut() {
            *last = with_ellipsis(last, usize::from(room));
        }
    }
    let needed = height(lines.len(), hint.is_some());
    let top = usize::from(natural)
        .min(usize::from(bottom).saturating_sub(needed))
        .max(usize::from(first));
    FilterBottomRows {
        top: u16::try_from(top).unwrap_or(natural),
        message: lines,
        hint,
        keys,
    }
}

/// `line` cut so that it and a closing ellipsis fit `room` columns, the
/// ellipsis added. Pure.
fn with_ellipsis(line: &str, room: usize) -> String {
    use unicode_width::UnicodeWidthChar as _;
    let mut out = String::new();
    let mut used = 0;
    for ch in line.chars() {
        let width = ch.width().unwrap_or(0);
        if used + width + 1 > room {
            break;
        }
        out.push(ch);
        used += width;
    }
    out.push('\u{2026}');
    out
}

/// Render the settings popup as a centered overlay: one row per setting
/// (color mode, timestamp mode, autoscroll, raw preview, SDP display,
/// syntax highlight) with the focused row emphasized.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Full frame area the popup is centered within.
/// * `app` - Application state (current mode values, focused item, theme).
///
/// # Side effects
/// Draws to `frame` (clearing the cells behind the popup) via direct
/// buffer painting; no state is mutated.
pub(in crate::tui) fn render_settings_popup(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let popup_width: u16 = 50;
    let popup_height: u16 = 12;
    let popup_area = centered_popup(area, popup_width, popup_height);

    // Clear the area behind the popup
    frame.render_widget(Clear, popup_area);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Settings ")
        .style(Style::default().bg(app.theme.background));

    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);

    let buf = frame.buffer_mut();
    let ix = inner.x;
    let iy = inner.y;

    // The same words the status line and the help use for each value, from
    // the one place each mode names itself.
    let on_off = |on: bool| if on { "On" } else { "Off" };
    let labels = [
        "Colors:",
        "Timestamps:",
        "Autoscroll:",
        "Detail pane:",
        "SDP:",
        "Syntax colors:",
    ];

    let values = [
        app.color_mode.name(),
        app.timestamp_mode.name(),
        on_off(app.call_list.autoscroll),
        on_off(app.flow.raw_preview),
        app.sdp_display_mode.name(),
        on_off(app.syntax_highlight),
    ];

    for (i, (label, value)) in labels.iter().zip(values.iter()).enumerate() {
        let focused = app.settings_dialog.focused_item == i;
        let style = if focused {
            Style::default()
                .fg(app.theme.selected)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(app.theme.foreground)
        };
        let value_style = if focused {
            Style::default()
                .fg(app.theme.header)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(app.theme.good)
        };

        let row_y = iy + 1 + i as u16;
        set_string_clipped(buf, inner, ix + 2, row_y, format!("{:<18}", label), style);
        set_string_clipped(
            buf,
            inner,
            ix + 20,
            row_y,
            format!("[{}]", value),
            value_style,
        );
    }

    // The keys this popup answers to. `Esc` closes it -- the controller has
    // always accepted it -- and until 2026-09-01 the popup never said so, so
    // the only way to learn it was to guess or read the source. A dialog that
    // does not name its own exit is the same defect as one that names it and
    // truncates it: from the user's side they are identical.
    let hint_y = iy + labels.len() as u16 + 2;
    if hint_y < iy + inner.height {
        set_string_clipped(
            buf,
            inner,
            ix + 2,
            hint_y,
            "\u{2191}/\u{2193} move \u{b7} Enter toggle \u{b7} Esc close",
            Style::default().fg(app.theme.muted),
        );
    }
}

/// Unit tests for the popup renderers: cursor branches, empty/populated
/// browser lists, field truncation and popup geometry.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::render::test_support::*;
    use crate::tui::{NameTarget, NoteEditorState, Popup};

    type TestError = Box<dyn std::error::Error>;

    /// Every cell of the Name Address popup drawn with `theme` at 80x24.
    fn name_popup_cells(theme: Theme) -> Result<Vec<ratatui::buffer::Cell>, TestError> {
        let mut app = app_naming_two();
        app.theme = theme;
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        terminal.draw(|frame| render_name_popup(frame, frame.area(), &app))?;
        Ok(terminal.backend().buffer().content().to_vec())
    }

    /// The Save dialog's text with `format` chosen, at 100x40.
    fn save_popup_text(app: &mut App, format: SaveFormat) -> Result<String, TestError> {
        app.save.format = format;
        let mut terminal = Terminal::new(TestBackend::new(100, 40))?;
        terminal.draw(|frame| render_save_popup(frame, frame.area(), app))?;
        let buf = terminal.backend().buffer();
        Ok((0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .filter_map(|x| buf.cell((x, y)).map(|c| c.symbol().to_string()))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }

    /// The Save dialog says which streams a WAV or an RTP JSON save will
    /// hold, before Enter: the store's every stream from a call list with
    /// no call.
    #[test]
    fn the_save_dialog_names_the_stream_scope_for_both_stream_formats() -> Result<(), TestError> {
        let mut app = App::new_test();
        for format in [SaveFormat::Wav, SaveFormat::RtpJson] {
            let text = save_popup_text(&mut app, format)?;
            assert!(
                text.contains("Streams: every stream sipnab holds"),
                "{format:?}: the dialog names the scope:\n{text}"
            );
        }
        Ok(())
    }

    /// A stream view with no stream highlighted: the dialog says nothing
    /// will be saved.
    #[test]
    fn the_save_dialog_warns_when_no_stream_is_highlighted() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.current_view = crate::tui::View::StreamList;
        app.sync_caches();
        let text = save_popup_text(&mut app, SaveFormat::RtpJson)?;
        assert!(
            text.contains("nothing will be saved"),
            "the dialog warns before Enter:\n{text}"
        );
        Ok(())
    }

    /// Formats that write no streams carry no `Streams:` line.
    #[test]
    fn the_save_dialog_has_no_stream_line_for_other_formats() -> Result<(), TestError> {
        let mut app = App::new_test();
        for format in [SaveFormat::Pcap, SaveFormat::Json, SaveFormat::Csv] {
            let text = save_popup_text(&mut app, format)?;
            assert!(!text.contains("Streams:"), "{format:?}:\n{text}");
        }
        Ok(())
    }

    /// The quit popup shows its preselected answer: a `[ Yes ]` button in
    /// reverse video beside `[ No ]`, and Enter named with Y.
    #[test]
    fn the_quit_popup_shows_yes_preselected() -> Result<(), TestError> {
        let app = App::new_test();
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        terminal.draw(|frame| render_quit_confirm_popup(frame, frame.area(), &app))?;
        let buf = terminal.backend().buffer();
        let rows: Vec<String> = (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .filter_map(|x| buf.cell((x, y)).map(|c| c.symbol().to_string()))
                    .collect()
            })
            .collect();
        let (y, row) = rows
            .iter()
            .enumerate()
            .find(|(_, r)| r.contains("[ Yes ]"))
            .ok_or("no [ Yes ] button")?;
        assert!(row.contains("[ No ]"), "the No button beside Yes: {row:?}");
        let x = row.find("[ Yes ]").ok_or("Yes column")?;
        let cell = buf
            .cell((u16::try_from(row[..x].chars().count())?, u16::try_from(y)?))
            .ok_or("the Yes cell")?;
        assert!(
            cell.modifier.contains(Modifier::REVERSED),
            "Yes is drawn selected (reverse video)"
        );
        assert!(
            rows.iter().any(|r| r.contains("Enter chooses")),
            "Enter is named as the key that takes the selected answer"
        );
        Ok(())
    }

    /// A two-answer confirmation's renderer.
    type ConfirmRenderer = fn(&mut ratatui::Frame, Rect, &App);

    /// The four two-answer confirmations: the popup, its renderer, its two
    /// buttons (Yes first), and whether Yes is preselected.
    fn confirmations() -> [(Popup, ConfirmRenderer, &'static str, &'static str, bool); 4] {
        [
            (
                Popup::QuitConfirm,
                render_quit_confirm_popup,
                "[ Yes ]",
                "[ No ]",
                true,
            ),
            (
                Popup::ClearConfirm(crate::tui::ClearKind::Calls),
                |f, a, app| render_clear_confirm_popup(f, a, app, crate::tui::ClearKind::Calls),
                "[ Discard ]",
                "[ Keep ]",
                false,
            ),
            (
                Popup::UnsavedNotes,
                render_unsaved_notes_popup,
                "[ Open anyway ]",
                "[ Keep this capture ]",
                false,
            ),
            (
                Popup::G729Install,
                render_g729_install_popup,
                "[ Download ]",
                "[ Not now ]",
                false,
            ),
        ]
    }

    /// Whether the first cell of `label` on screen is drawn in reverse
    /// video, the look of the selected button.
    fn button_selected(buf: &ratatui::buffer::Buffer, label: &str) -> Result<bool, TestError> {
        for y in 0..buf.area.height {
            let row: String = (0..buf.area.width)
                .filter_map(|x| buf.cell((x, y)).map(|c| c.symbol().to_string()))
                .collect();
            if let Some(at) = row.find(label) {
                let x = u16::try_from(row[..at].chars().count())?;
                let cell = buf.cell((x, y)).ok_or("the button's cell")?;
                return Ok(cell.modifier.contains(Modifier::REVERSED));
            }
        }
        Err(format!("no {label} button on screen").into())
    }

    /// `popup` drawn by `draw` at 80x24 after `moves` presses of Tab through
    /// the real key handler.
    fn confirmation_after_tabs(
        popup: &Popup,
        draw: ConfirmRenderer,
        moves: usize,
    ) -> Result<ratatui::buffer::Buffer, TestError> {
        let mut app = app_with_dialog()?;
        app.set_capture_mode("Online (eth0)".to_string());
        app.active_popup = Some(popup.clone());
        for _ in 0..moves {
            crate::tui::controllers::handle_key_event(
                &mut app,
                crate::tui::KeyEvent::new(crate::tui::KeyCode::Tab, crate::tui::KeyModifiers::NONE),
            );
        }
        assert_eq!(
            app.active_popup.as_ref(),
            Some(popup),
            "Tab leaves {popup:?} open"
        );
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        terminal.draw(|frame| draw(frame, frame.area(), &app))?;
        Ok(terminal.backend().buffer().clone())
    }

    /// Success: every confirmation draws its two answers as buttons, the
    /// preselected one in reverse video.
    #[test]
    fn every_confirmation_draws_its_preselected_button() -> Result<(), TestError> {
        for (popup, draw, yes, no, yes_first) in confirmations() {
            let buf = confirmation_after_tabs(&popup, draw, 0)?;
            assert_eq!(button_selected(&buf, yes)?, yes_first, "{popup:?}: {yes}");
            assert_eq!(button_selected(&buf, no)?, !yes_first, "{popup:?}: {no}");
        }
        Ok(())
    }

    /// Success: after Tab the other button is drawn selected. The defect
    /// reported on 0.5.280: the highlight never moved.
    #[test]
    fn the_selected_button_follows_tab() -> Result<(), TestError> {
        for (popup, draw, yes, no, yes_first) in confirmations() {
            let buf = confirmation_after_tabs(&popup, draw, 1)?;
            assert_eq!(button_selected(&buf, yes)?, !yes_first, "{popup:?}: {yes}");
            assert_eq!(button_selected(&buf, no)?, yes_first, "{popup:?}: {no}");
        }
        Ok(())
    }

    /// Edge: two Tabs bring the highlight back to the preselected button.
    #[test]
    fn two_tabs_bring_the_highlight_back() -> Result<(), TestError> {
        for (popup, draw, yes, no, yes_first) in confirmations() {
            let buf = confirmation_after_tabs(&popup, draw, 2)?;
            assert_eq!(button_selected(&buf, yes)?, yes_first, "{popup:?}: {yes}");
            assert_eq!(button_selected(&buf, no)?, !yes_first, "{popup:?}: {no}");
        }
        Ok(())
    }

    /// Success: every confirmation names the keys that move and choose.
    #[test]
    fn every_confirmation_names_the_moving_keys() -> Result<(), TestError> {
        for (popup, draw, ..) in confirmations() {
            let text = frame_text(&confirmation_after_tabs(&popup, draw, 0)?)?;
            for part in ["Tab/arrows move", "Enter chooses"] {
                assert!(text.contains(part), "{popup:?}: {part:?} missing:\n{text}");
            }
        }
        Ok(())
    }

    /// Failure: under NO_COLOR the selected button is still told apart, by
    /// reverse video rather than by color.
    #[test]
    fn the_selected_button_shows_under_no_color() -> Result<(), TestError> {
        for (popup, draw, yes, no, yes_first) in confirmations() {
            let mut app = app_with_dialog()?;
            app.theme = Theme::monochrome();
            app.active_popup = Some(popup.clone());
            let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
            terminal.draw(|frame| draw(frame, frame.area(), &app))?;
            let buf = terminal.backend().buffer();
            assert_eq!(button_selected(buf, yes)?, yes_first, "{popup:?}: {yes}");
            assert_eq!(button_selected(buf, no)?, !yes_first, "{popup:?}: {no}");
        }
        Ok(())
    }

    /// Failure: under NO_COLOR the Name Address popup paints no color. Its
    /// selected endpoint and its cursor painted a gray band with black text.
    #[test]
    fn the_name_popup_paints_no_color_under_no_color() -> Result<(), TestError> {
        for cell in name_popup_cells(Theme::monochrome())? {
            assert_eq!(cell.bg, Color::Reset, "background of {:?}", cell.symbol());
            assert_eq!(cell.fg, Color::Reset, "text color of {:?}", cell.symbol());
        }
        Ok(())
    }

    /// Success: under NO_COLOR the selected endpoint and the cursor of the
    /// Name Address popup are reverse video, so both are still visible.
    #[test]
    fn the_name_popup_marks_its_selection_in_reverse_under_no_color() -> Result<(), TestError> {
        let reversed = name_popup_cells(Theme::monochrome())?
            .iter()
            .filter(|c| c.modifier.contains(Modifier::REVERSED))
            .count();
        // " 192.0.2.10 " is 12 cells and the cursor is 1.
        assert_eq!(reversed, 13, "the selected endpoint and the cursor");
        Ok(())
    }

    /// Failure: under NO_COLOR a selected popup item paints no color.
    #[test]
    fn a_selected_item_paints_no_color_under_no_color() {
        let style = selected_item_style(&Theme::monochrome());
        assert_eq!(style.bg, None, "no background color: {style:?}");
        assert_eq!(style.fg, None, "no text color: {style:?}");
    }

    /// Success: the text of a selected popup item meets WCAG AA on the
    /// selection band of the default theme. Black on the default yellow was
    /// 4.0:1.
    #[test]
    fn a_selected_item_meets_aa_with_the_default_theme() -> Result<(), TestError> {
        let style = selected_item_style(&Theme::default());
        let (fg, bg) = (
            style.fg.ok_or("a text color")?,
            style.bg.ok_or("a band color")?,
        );
        let ratio = crate::tui::theme::contrast_ratio(fg, bg).ok_or("measurable colors")?;
        assert!(
            ratio >= crate::tui::theme::AA_TEXT_CONTRAST,
            "{fg:?} on {bg:?} is {ratio}:1"
        );
        Ok(())
    }

    /// Edge: on a light selection band the text of a selected item is black.
    #[test]
    fn a_selected_item_is_black_on_a_light_band() {
        let theme = Theme {
            selected: Color::LightYellow,
            ..Theme::default()
        };
        let style = selected_item_style(&theme);
        assert_eq!(style.fg, Some(Color::Black), "text: {style:?}");
        assert_eq!(style.bg, Some(Color::LightYellow), "band: {style:?}");
    }

    /// Success: on a dark selection band the text of a selected item is
    /// white.
    #[test]
    fn a_selected_item_is_white_on_a_dark_band() {
        let theme = Theme {
            selected: Color::Blue,
            ..Theme::default()
        };
        let style = selected_item_style(&theme);
        assert_eq!(style.fg, Some(Color::White), "text: {style:?}");
        assert_eq!(style.bg, Some(Color::Blue), "band: {style:?}");
    }

    /// Failure: an indexed band cannot be measured, so its text falls back
    /// to white and the band is still painted.
    #[test]
    fn a_selected_item_on_an_indexed_band_falls_back_to_white() {
        let theme = Theme {
            selected: Color::Indexed(24),
            ..Theme::default()
        };
        let style = selected_item_style(&theme);
        assert_eq!(style.fg, Some(Color::White), "text: {style:?}");
        assert_eq!(style.bg, Some(Color::Indexed(24)), "band: {style:?}");
    }

    /// Edge: a color theme whose `selected` is the terminal default has no
    /// band to paint, so the selected item is reverse video.
    #[test]
    fn a_selected_item_without_a_band_is_reversed() {
        let theme = Theme {
            selected: Color::Reset,
            ..Theme::default()
        };
        let style = selected_item_style(&theme);
        assert_eq!(style.bg, None, "no band: {style:?}");
        assert!(
            style.add_modifier.contains(Modifier::REVERSED),
            "reverse video: {style:?}"
        );
    }

    /// Success: a selected item is bold with a color theme and without one.
    #[test]
    fn a_selected_item_is_bold_in_every_theme() {
        for theme in [Theme::default(), Theme::monochrome()] {
            let style = selected_item_style(&theme);
            assert!(
                style.add_modifier.contains(Modifier::BOLD),
                "bold: {style:?}"
            );
        }
    }

    /// Every cell of the file browser listing two files, the first
    /// selected, drawn with `theme` at 100x24.
    fn file_browser_cells(theme: Theme) -> Result<Vec<ratatui::buffer::Cell>, TestError> {
        let mut app = App::new_test();
        app.theme = theme;
        app.file_open.entries = ["first.pcap", "second.pcap"]
            .iter()
            .map(|name| crate::tui::state::FileEntry {
                name: (*name).to_string(),
                path: std::path::PathBuf::from(name),
                is_dir: false,
            })
            .collect();
        app.file_open.selected = 0;
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        terminal.draw(|frame| {
            let inner = centered_popup(frame.area(), 80, 22);
            render_file_open_browser(frame, inner, &app);
        })?;
        Ok(terminal.backend().buffer().content().to_vec())
    }

    /// Success: under NO_COLOR the file browser's selected entry is reverse
    /// video and the other entry is not.
    #[test]
    fn the_selected_file_is_reversed_under_no_color() -> Result<(), TestError> {
        let cells = file_browser_cells(Theme::monochrome())?;
        let text = |reversed: bool| -> String {
            cells
                .iter()
                .filter(|c| c.modifier.contains(Modifier::REVERSED) == reversed)
                .map(ratatui::buffer::Cell::symbol)
                .collect()
        };
        assert!(text(true).contains("first.pcap"), "the selected entry");
        assert!(text(false).contains("second.pcap"), "the other entry");
        assert!(!text(true).contains("second.pcap"), "only one is selected");
        Ok(())
    }

    /// Failure: under NO_COLOR the file browser paints no color.
    #[test]
    fn the_file_browser_paints_no_color_under_no_color() -> Result<(), TestError> {
        for cell in file_browser_cells(Theme::monochrome())? {
            assert_eq!(cell.bg, Color::Reset, "background of {:?}", cell.symbol());
            assert_eq!(cell.fg, Color::Reset, "text color of {:?}", cell.symbol());
        }
        Ok(())
    }

    /// Edge: with the default theme the file browser's selected entry is
    /// on the `selected` band in the text color that meets WCAG AA on it.
    #[test]
    fn the_selected_file_meets_aa_with_the_default_theme() -> Result<(), TestError> {
        let theme = Theme::default();
        let band = theme.selected;
        let cells = file_browser_cells(theme)?;
        let on_band: Vec<_> = cells.iter().filter(|c| c.bg == band).collect();
        let text: String = on_band.iter().map(|c| c.symbol()).collect();
        assert!(
            text.contains("first.pcap"),
            "the band holds the entry: {text:?}"
        );
        for cell in on_band {
            let ratio =
                crate::tui::theme::contrast_ratio(cell.fg, band).ok_or("measurable colors")?;
            assert!(
                ratio >= crate::tui::theme::AA_TEXT_CONTRAST,
                "{:?} on the band is {ratio}:1",
                cell.fg
            );
        }
        Ok(())
    }

    /// Edge: with a name typed and the cursor inside it, the cursor is the
    /// one cell holding the character under it.
    #[test]
    fn the_name_popup_cursor_sits_on_the_character_under_it() -> Result<(), TestError> {
        let mut app = app_naming_two();
        app.name_dialog.targets[0].name = "edge".to_string();
        app.name_dialog.cursor = 1;
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        terminal.draw(|frame| render_name_popup(frame, frame.area(), &app))?;
        let cursor: Vec<String> = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .filter(|c| c.bg == Color::White)
            .map(|c| c.symbol().to_string())
            .collect();
        assert_eq!(cursor, ["d"], "the cursor is on the second letter");
        Ok(())
    }

    /// Failure: under NO_COLOR a rejected name's error line carries no
    /// color either.
    #[test]
    fn a_name_error_has_no_color_under_no_color() -> Result<(), TestError> {
        let mut app = app_naming_two();
        app.theme = Theme::monochrome();
        app.name_dialog.error = Some("a name may not contain a space".to_string());
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        terminal.draw(|frame| render_name_popup(frame, frame.area(), &app))?;
        let buf = terminal.backend().buffer();
        assert!(
            frame_text(buf)?.contains("a name may not contain a space"),
            "the error is drawn"
        );
        for cell in buf.content() {
            assert_eq!(cell.fg, Color::Reset, "text color of {:?}", cell.symbol());
            assert_eq!(cell.bg, Color::Reset, "background of {:?}", cell.symbol());
        }
        Ok(())
    }

    /// Edge: the Name Address popup's cursor is the cursor every other text
    /// field draws, a white block with the default theme.
    #[test]
    fn the_name_popup_cursor_is_the_shared_cursor() -> Result<(), TestError> {
        let white = name_popup_cells(Theme::default())?
            .iter()
            .filter(|c| c.bg == Color::White)
            .count();
        assert_eq!(white, 1, "one cursor cell, drawn as the shared white block");
        Ok(())
    }

    /// The clear confirmation drawn over an app holding one dialog, with
    /// `theme`, at `cols` x `rows`.
    fn clear_confirm_buffer(
        theme: Theme,
        cols: u16,
        rows: u16,
    ) -> Result<ratatui::buffer::Buffer, TestError> {
        let mut app = app_with_dialog()?;
        app.theme = theme;
        let mut terminal = Terminal::new(TestBackend::new(cols, rows))?;
        terminal.draw(|frame| {
            render_clear_confirm_popup(frame, frame.area(), &app, crate::tui::ClearKind::Calls);
        })?;
        Ok(terminal.backend().buffer().clone())
    }

    /// Success: the clear confirmation says what is discarded, why it asks,
    /// both answers and which is the default.
    #[test]
    fn the_clear_confirmation_says_what_is_discarded_and_the_default() -> Result<(), TestError> {
        let text = frame_text(&clear_confirm_buffer(Theme::default(), 80, 24)?)?;
        for part in [
            "Discard the 1 dialog and 0 RTP streams?",
            "cannot be read again",
            "[ Discard ]",
            "[ Keep ]",
            "Y discard",
            "N/Esc keep",
        ] {
            assert!(text.contains(part), "{part:?} missing:\n{text}");
        }
        Ok(())
    }

    /// Failure: under NO_COLOR the clear confirmation paints no color.
    #[test]
    fn the_clear_confirmation_paints_no_color_under_no_color() -> Result<(), TestError> {
        for cell in clear_confirm_buffer(Theme::monochrome(), 80, 24)?.content() {
            assert_eq!(cell.fg, Color::Reset, "text color of {:?}", cell.symbol());
            assert_eq!(cell.bg, Color::Reset, "background of {:?}", cell.symbol());
        }
        Ok(())
    }

    /// Edge: at the 40x6 floor the clear confirmation still shows how to
    /// answer. With the answers on the last line they were cut off.
    #[test]
    fn the_clear_confirmation_shows_its_answers_at_the_floor() -> Result<(), TestError> {
        let buf = clear_confirm_buffer(Theme::default(), 40, 6)?;
        let text = frame_text(&buf)?;
        assert!(text.contains("[ Discard ]"), "{text}");
        assert!(text.contains("[ Keep ]"), "{text}");
        assert!(
            button_selected(&buf, "[ Keep ]")?,
            "Keep is drawn selected at the floor too:\n{text}"
        );
        Ok(())
    }

    /// Failure: under NO_COLOR the text cursor paints no color. It painted a
    /// fixed white block with black text.
    #[test]
    fn the_text_cursor_paints_no_color_under_no_color() {
        let style = cursor_style(&Theme::monochrome());
        assert_eq!(style.bg, None, "no background color: {style:?}");
        assert_eq!(style.fg, None, "no text color: {style:?}");
    }

    /// Success: under NO_COLOR the text cursor is reverse video.
    #[test]
    fn the_text_cursor_is_reversed_under_no_color() {
        let style = cursor_style(&Theme::monochrome());
        assert!(
            style.add_modifier.contains(Modifier::REVERSED),
            "reverse video: {style:?}"
        );
    }

    /// Edge: with a color theme the cursor keeps its white block, as before.
    #[test]
    fn the_text_cursor_is_a_white_block_with_the_default_theme() {
        let style = cursor_style(&Theme::default());
        assert_eq!(style.bg, Some(Color::White), "the block: {style:?}");
        assert_eq!(style.fg, Some(Color::Black), "the text: {style:?}");
    }

    /// Edge: with an empty path under NO_COLOR, the cursor is a reversed
    /// space after the label, so an empty field still shows where typing goes.
    #[test]
    fn an_empty_path_shows_a_reversed_cursor_under_no_color() -> Result<(), TestError> {
        let theme = Theme::monochrome();
        let spans = path_with_cursor_spans("  Save to: ", "", 0, &theme);
        let cursor = spans.last().ok_or("the cursor span")?;
        assert_eq!(cursor.content, " ", "the cursor is one space");
        assert!(
            cursor.style.add_modifier.contains(Modifier::REVERSED),
            "reverse video: {:?}",
            cursor.style
        );
        assert_eq!(cursor.style.bg, None, "no color: {:?}", cursor.style);
        Ok(())
    }

    /// Flatten a rendered frame to text, one line per row.
    fn frame_text(buf: &ratatui::buffer::Buffer) -> Result<String, TestError> {
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(
                    buf.cell((x, y))
                        .ok_or("the cell lies inside the buffer")?
                        .symbol(),
                );
            }
            text.push('\n');
        }
        Ok(text)
    }

    /// An `App` whose Name Address popup offers two endpoints.
    fn app_naming_two() -> App {
        let mut app = App::new_test();
        app.name_dialog.targets = vec![
            NameTarget {
                ip: "192.0.2.10".to_string(),
                name: String::new(),
            },
            NameTarget {
                ip: "192.0.2.20".to_string(),
                name: String::new(),
            },
        ];
        app.name_dialog.active = 0;
        app
    }

    /// The Name Address popup shows its whole hint, including how to cancel.
    ///
    /// Reported from the UI on 2026-09-01: pressing `N` opened a popup whose
    /// last hint was cut off mid-word. The width was a constant 60 and the
    /// two-endpoint hint is 66 columns, so `Esc cancel` -- the only way out
    /// that the popup names -- fell off the right edge. `Paragraph` has no
    /// `wrap` here, so an overlong line truncates silently rather than
    /// flowing, which is why nothing failed.
    ///
    /// A popup that does not say how to close it is the worst line to lose.
    #[test]
    fn name_popup_shows_its_whole_hint_including_how_to_cancel() -> Result<(), TestError> {
        let app = app_naming_two();
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        terminal.draw(|frame| {
            let area = frame.area();
            render_name_popup(frame, area, &app);
        })?;
        let text = frame_text(terminal.backend().buffer())?;

        for fragment in [
            "Tab switch endpoint",
            "Enter save all",
            "empty clears",
            "Esc cancel",
        ] {
            assert!(
                text.contains(fragment),
                "the Name Address popup truncated {fragment:?} off its hint. \
                 The popup must be wide enough for what it says, and the \
                 cancel key is the one line a user needs when they are \
                 stuck.\n{text}"
            );
        }
        Ok(())
    }

    /// The single-endpoint hint fits too.
    ///
    /// The other arm of the same branch. It happened to fit at width 60, which
    /// is exactly why the bug survived: the common case looked right.
    #[test]
    fn name_popup_single_endpoint_shows_its_whole_hint() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.name_dialog.targets = vec![NameTarget {
            ip: "192.0.2.10".to_string(),
            name: String::new(),
        }];
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        terminal.draw(|frame| {
            let area = frame.area();
            render_name_popup(frame, area, &app);
        })?;
        let text = frame_text(terminal.backend().buffer())?;
        for fragment in ["Enter save", "empty name clears", "Esc cancel"] {
            assert!(
                text.contains(fragment),
                "the single-endpoint popup truncated {fragment:?}\n{text}"
            );
        }
        Ok(())
    }

    /// Every popup entry point, rendered, with the text it must not lose.
    ///
    /// A popup that truncates the line naming its exit key leaves a user with
    /// no visible way out, which is what `N` did on 2026-09-01. `Paragraph`
    /// does not wrap here, so an overlong line vanishes off the right edge in
    /// silence -- no panic, no warning, nothing to fail.
    ///
    /// Rendered at 120x40: wide enough that any truncation is the POPUP's own
    /// sizing rather than the terminal's, which is the distinction that
    /// matters. A popup free to be as wide as it likes and still cutting its
    /// own text is a bug; one squeezed by an 80-column terminal is a
    /// trade-off.
    /// One overlay: its name, and the call that draws it into a frame.
    type Overlay = (
        &'static str,
        fn(&mut ratatui::Frame, Rect, &App) -> Result<(), TestError>,
    );

    /// Popups whose entry point is compiled in this build but can never open.
    ///
    /// `render_archive_password_popup` keeps its signature in every build so
    /// the `Popup` dispatch is the same everywhere, and without the `archive`
    /// feature its body is empty: nothing can open `Popup::ArchivePassword`
    /// and there is no question to draw. Its row in `popup_renders` cannot
    /// even be built there, so that row is gated on `archive` too.
    ///
    /// The table coverage gate and the overlay count both read THIS list.
    /// Before it existed, the overlay count subtracted one by hand for
    /// `archive` and the coverage gate did not, so the coverage gate failed in
    /// every TUI build without `archive` -- the default feature set among
    /// them -- and no CI step ran it there.
    /// `every_popup_left_out_of_the_table_draws_nothing` holds each name here
    /// to the claim that it draws nothing.
    fn inert_in_this_build() -> &'static [&'static str] {
        if cfg!(feature = "archive") {
            &[]
        } else {
            &["archive_password"]
        }
    }

    /// The entry point of an inert popup, so its emptiness can be proven.
    fn inert_render(name: &str) -> Option<fn(&mut ratatui::Frame, Rect, &App)> {
        match name {
            "archive_password" => Some(render_archive_password_popup),
            _ => None,
        }
    }

    /// The body of `render_{name}_popup` in `src`: from its `fn` line to the
    /// closing brace rustfmt puts in column 0.
    fn entry_point_body<'s>(src: &'s str, name: &str) -> Option<&'s str> {
        let start = src.find(&format!("pub(in crate::tui) fn render_{name}_popup("))?;
        let len = src[start..].find("\n}\n")?;
        Some(&src[start..start + len])
    }

    fn popup_renders() -> Vec<Overlay> {
        vec![
            ("save", |f, a, app| {
                render_save_popup(f, a, app);
                Ok(())
            }),
            ("name", |f, a, app| {
                render_name_popup(f, a, app);
                Ok(())
            }),
            ("file_open", |f, a, app| {
                render_file_open_popup(f, a, app);
                Ok(())
            }),
            ("settings", |f, a, app| {
                render_settings_popup(f, a, app);
                Ok(())
            }),
            ("filter", |f, a, app| {
                render_filter_popup(f, a, &app.filter_dialog, &app.theme);
                Ok(())
            }),
            ("quit_confirm", |f, a, app| {
                render_quit_confirm_popup(f, a, app);
                Ok(())
            }),
            ("clear_confirm", |f, a, app| {
                render_clear_confirm_popup(f, a, app, crate::tui::ClearKind::Calls);
                Ok(())
            }),
            ("g729_install", |f, a, app| {
                render_g729_install_popup(f, a, app);
                Ok(())
            }),
            // The editor draws only while a note is being typed, so it is
            // rendered here with one open, on an operator's longest line.
            ("note_editor", |f, a, _app| {
                let mut app = App::new_test();
                let frame = crate::capture::resolve::parse_pointer("cap.pcap#0@00000000000000a1")
                    .map_err(|e| format!("a test pointer: {e:?}"))?;
                let mut editor = crate::annotate::tui::NoteEditor::new(None);
                for c in "the 183 here carried a second SDP answer the SBC never acked".chars() {
                    editor.insert(c);
                }
                app.note_editor = Some(NoteEditorState { frame, editor });
                render_note_editor_popup(f, a, &app);
                Ok(())
            }),
            ("unsaved_notes", |f, a, app| {
                render_unsaved_notes_popup(f, a, app);
                Ok(())
            }),
            // Drawn after `Y` copied a filter, so rendered with a command
            // long enough to wrap.
            ("command_line", |f, a, app| {
                let command = format!(
                    "sipnab -I /srv/evidence/trunk-b/call.pcap --filter 'payload =~ '\\''{}'\\'''",
                    "X-Foo".repeat(20)
                );
                render_command_line_popup(f, a, &command, &app.theme);
                Ok(())
            }),
            // Drawn only while a load waits on a password, so rendered with
            // one open: a long archive and member name, after a wrong try.
            #[cfg(feature = "archive")]
            ("archive_password", |f, a, _app| {
                let mut app = App::new_test();
                let (reply, _answer) = std::sync::mpsc::sync_channel(1);
                app.archive_entry = Some(crate::tui::archive_password::PasswordEntry::new(
                    crate::tui::archive_password::PasswordAsk {
                        request: crate::capture::archive::password::PromptRequest {
                            archive: "/srv/evidence/2026-09-22/trunk-b/evidence.zip".into(),
                            member: "voip/ring/call-000317.pcap".into(),
                            attempt: 2,
                            of: 3,
                            after_wrong: true,
                        },
                        reply,
                    },
                ));
                render_archive_password_popup(f, a, &app);
                Ok(())
            }),
        ]
    }

    /// Every popup shows how to leave it.
    ///
    /// The generalized form of the `N` defect. The exit key is the one piece
    /// of text a stuck user needs, and it is always last in the hint -- which
    /// makes it the first thing a too-narrow popup drops.
    #[test]
    fn every_popup_renders_its_exit_key_in_full() -> Result<(), TestError> {
        let mut app = app_naming_two();
        app.filter_dialog = FilterDialogState::default();
        let mut checked = 0;

        for (name, render) in popup_renders() {
            let mut terminal = Terminal::new(TestBackend::new(120, 40))?;
            let mut rendered: Result<(), TestError> = Ok(());
            terminal.draw(|frame| {
                let area = frame.area();
                rendered = render(frame, area, &app);
            })?;
            rendered?;
            let text = frame_text(terminal.backend().buffer())?;
            checked += 1;
            assert!(
                text.contains("Esc"),
                "the {name} popup does not render `Esc` anywhere, so it never \
                 tells a user how to close it -- or it named the key and cut \
                 it off the right edge, which looks identical to a \
                 user.\n{text}"
            );
        }
        assert!(
            checked >= 5,
            "only {checked} popup(s) exercised; the table is not covering the \
             module and this gate proves little"
        );
        Ok(())
    }

    /// The table covers every popup the module exposes.
    ///
    /// Without this, a popup added later is simply absent from the gate --
    /// and an uncovered popup looks exactly like a covered one that passes.
    #[test]
    fn the_popup_table_covers_every_popup_entry_point() -> Result<(), TestError> {
        let src = include_str!("popups.rs");
        let exposed: Vec<&str> = src
            .lines()
            .filter_map(|l| l.trim().strip_prefix("pub(in crate::tui) fn render_"))
            .filter_map(|l| l.split(['(', '<']).next())
            // Excluded, each with the reason it is not a popup entry point:
            //   file_open_*       bodies dispatched from render_file_open_popup,
            //                     drawn into its inner area rather than
            //                     centering themselves;
            //   filter_text_field one field inside the filter popup, with no
            //                     border, no exit and nothing to close.
            .filter(|n| {
                !matches!(
                    *n,
                    "file_open_browser" | "file_open_manual" | "filter_text_field"
                )
            })
            .collect();
        let covered: Vec<&str> = popup_renders().iter().map(|(n, _)| *n).collect();

        // A name that is inert here and still has a row is a stale list: the
        // row proves the popup can be drawn in this build.
        for name in inert_in_this_build() {
            assert!(
                !covered.contains(name),
                "{name} is listed as inert in this build and the table renders \
                 it, so the list is stale. Covered: {covered:?}"
            );
        }

        assert!(
            exposed.len() >= 5,
            "only {} popup entry point(s) found; the scan is wrong: \
             {exposed:?}",
            exposed.len()
        );
        for name in &exposed {
            let stem = name.trim_end_matches("_popup");
            if inert_in_this_build().contains(&stem) {
                continue;
            }
            assert!(
                covered.contains(&stem),
                "render_{name} is a popup and no row of the table renders it, \
                 so nothing checks that it shows its exit key. Covered: \
                 {covered:?}"
            );
        }
        Ok(())
    }

    /// A popup left out of the table really draws nothing in this build.
    ///
    /// The negative control for `inert_in_this_build`. Leaving a popup out of
    /// the exit-key gate is honest only while it cannot show a user anything;
    /// one that starts drawing must get a row, and this is what says so.
    #[test]
    fn every_popup_left_out_of_the_table_draws_nothing() -> Result<(), TestError> {
        let app = App::new_test();
        for name in inert_in_this_build() {
            let render = inert_render(name)
                .ok_or_else(|| format!("inert_render has no entry point for {name}"))?;
            let mut terminal = Terminal::new(TestBackend::new(120, 40))?;
            terminal.draw(|frame| {
                let area = frame.area();
                render(frame, area, &app);
            })?;
            let text = frame_text(terminal.backend().buffer())?;
            assert!(
                text.trim().is_empty(),
                "the {name} popup is left out of the table as inert in this \
                 build, and it drew something. Give it a row in \
                 popup_renders.\n{text}"
            );
        }
        Ok(())
    }

    /// The name popup grows for content a constant width could not have known.
    ///
    /// The fix is content-driven sizing, not a bigger constant. An IPv6
    /// endpoint row plus an inline validation error is longer than anything
    /// the original 60 was chosen for, and a wider constant would fail the
    /// same way one address later.
    #[test]
    fn name_popup_grows_for_long_addresses_and_an_error() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.name_dialog.targets = vec![
            NameTarget {
                ip: "2001:0db8:85a3:0000:0000:8a2e:0370:7334".to_string(),
                name: "edge-proxy-frankfurt".to_string(),
            },
            NameTarget {
                ip: "2001:0db8:85a3:0000:0000:8a2e:0370:99ff".to_string(),
                name: String::new(),
            },
        ];
        app.name_dialog.error = Some("a name may not contain a space".to_string());

        let mut terminal = Terminal::new(TestBackend::new(160, 40))?;
        terminal.draw(|frame| {
            let area = frame.area();
            render_name_popup(frame, area, &app);
        })?;
        let text = frame_text(terminal.backend().buffer())?;

        for fragment in [
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "a name may not contain a space",
            "Esc cancel",
        ] {
            assert!(
                text.contains(fragment),
                "the popup cut off {fragment:?}; sizing must follow the \
                 content, because a constant cannot know how long an address \
                 or an error will be\n{text}"
            );
        }
        Ok(())
    }

    /// A terminal too narrow for the popup does not panic.
    ///
    /// The other end. Content-driven sizing must still clamp: a popup wider
    /// than the frame is an arithmetic underflow away from a crash, and the
    /// user resizing their terminal is not an error case.
    #[test]
    fn name_popup_survives_a_terminal_narrower_than_its_content() -> Result<(), TestError> {
        let app = app_naming_two();
        for w in [10u16, 20, 30, 40, 66, 70] {
            let mut terminal = Terminal::new(TestBackend::new(w, 12))?;
            terminal
                .draw(|frame| {
                    let area = frame.area();
                    render_name_popup(frame, area, &app);
                })
                .map_err(|e| format!("width {w} panicked: {e}"))?;
        }
        Ok(())
    }

    /// The text a rendered frame actually shows, borders and blanks stripped.
    ///
    /// Only rows carrying a letter or digit survive, so a box-drawing border
    /// -- whose width changes with the popup -- cannot make two renderings of
    /// the same content look different.
    fn content_lines(buf: &ratatui::buffer::Buffer) -> Result<Vec<String>, TestError> {
        Ok(frame_text(buf)?
            .lines()
            .map(|l| {
                l.chars()
                    .filter(|c| !"\u{2500}\u{2502}\u{250c}\u{2510}\u{2514}\u{2518}".contains(*c))
                    .collect::<String>()
                    .trim()
                    .to_string()
            })
            .filter(|l| l.chars().any(|c| c.is_alphanumeric()))
            .collect())
    }

    /// Every overlay, including the one that does not live in this module.
    fn every_overlay() -> Vec<Overlay> {
        let mut all = popup_renders();
        all.push(("column_selector", |f, a, app| {
            crate::tui::call_list::render_column_selector(f, a, &app.call_list, &app.theme);
            Ok(())
        }));
        all
    }

    /// No popup shows MORE text when the terminal grows.
    ///
    /// The general detector, and the one that needs no knowledge of any
    /// popup's strings. If a popup is complete at 100 columns, widening the
    /// terminal to 240 cannot reveal anything new; if widening does reveal
    /// something, the popup was clipping its own content at 100 and a user on
    /// an ordinary terminal was reading a truncated dialog.
    ///
    /// This is what would have caught `N` without anyone knowing the hint's
    /// length, and it catches the next one the same way.
    #[test]
    fn no_popup_shows_more_text_when_the_terminal_grows() -> Result<(), TestError> {
        let app = app_naming_two();
        for (name, render) in every_overlay() {
            let mut small = Terminal::new(TestBackend::new(100, 40))?;
            let mut rendered: Result<(), TestError> = Ok(());
            small.draw(|f| {
                let a = f.area();
                rendered = render(f, a, &app);
            })?;
            rendered?;
            let at_100 = content_lines(small.backend().buffer())?;

            let mut large = Terminal::new(TestBackend::new(240, 60))?;
            let mut rendered: Result<(), TestError> = Ok(());
            large.draw(|f| {
                let a = f.area();
                rendered = render(f, a, &app);
            })?;
            rendered?;
            let at_240 = content_lines(large.backend().buffer())?;

            assert_eq!(
                at_100, at_240,
                "the {name} popup renders different text at 100 columns than \
                 at 240, which means it was CLIPPING its own content on the \
                 narrower one. Size the popup to what it draws rather than to \
                 a constant.\nat 100: {at_100:#?}\nat 240: {at_240:#?}"
            );
        }
        Ok(())
    }

    /// Every overlay in the TUI is covered by these gates.
    ///
    /// `render_widget(Clear, ..)` is what makes something an overlay, so it is
    /// the honest way to enumerate them — a new popup anywhere in `src/tui/`
    /// is caught here rather than quietly going ungated. `render_column_
    /// selector` lives in `call_list.rs` and was missed by a table that only
    /// read this module.
    #[test]
    fn every_tui_overlay_is_covered_by_these_gates() -> Result<(), TestError> {
        let sources = [
            ("popups", include_str!("popups.rs")),
            ("call_list", include_str!("../call_list.rs")),
        ];
        let mut overlays = 0;
        for (_where, src) in sources {
            // The CALL form, not the bare substring: prose in this file that
            // explains the rule would otherwise count as an overlay, and a
            // scanner that counts its own documentation is measuring itself.
            // Production code only: the tests below render overlays too, and
            // a scanner that counts its own fixtures is measuring itself.
            let production = src.split("\nmod tests {").next().unwrap_or(src);
            overlays += production.matches("frame.render_widget(Clear").count();
        }
        // An inert popup's overlay is in the source text and not in this
        // build, and neither is its row in the table. Its own `Clear` calls
        // are counted out, not a constant, so a second inert popup cannot be
        // miscounted.
        for name in inert_in_this_build() {
            let body = entry_point_body(include_str!("popups.rs"), name)
                .ok_or_else(|| format!("no entry point found for the inert popup {name}"))?;
            overlays -= body.matches("frame.render_widget(Clear").count();
        }
        let covered = every_overlay().len();
        assert!(
            overlays >= 6,
            "only {overlays} overlay(s) found by scanning for \
             `render_widget(Clear`; the scan is wrong and this gate proves \
             nothing"
        );
        assert_eq!(
            covered, overlays,
            "the TUI draws {overlays} overlay(s) and these gates cover \
             {covered}. An uncovered popup looks exactly like a covered one \
             that passes."
        );
        Ok(())
    }

    /// Every overlay names the key that closes it.
    ///
    /// Four popups had a working `Esc` their controller accepted and their
    /// rendering never mentioned: settings, filter, the column selector, and
    /// the name popup, which named it and then cut it off. From the keyboard
    /// those are the same defect.
    #[test]
    fn every_overlay_names_the_key_that_closes_it() -> Result<(), TestError> {
        let app = app_naming_two();
        for (name, render) in every_overlay() {
            let mut terminal = Terminal::new(TestBackend::new(140, 44))?;
            let mut rendered: Result<(), TestError> = Ok(());
            terminal.draw(|f| {
                let a = f.area();
                rendered = render(f, a, &app);
            })?;
            rendered?;
            let text = frame_text(terminal.backend().buffer())?;
            assert!(
                text.contains("Esc"),
                "the {name} overlay never names `Esc`, so a user has no way \
                 to learn how to leave it short of reading the source\n{text}"
            );
        }
        Ok(())
    }

    /// Every overlay survives a terminal far too small for it.
    ///
    /// Content-driven sizing must still clamp. A popup wider than the frame is
    /// one subtraction away from a panic, and resizing a terminal is not an
    /// error case.
    #[test]
    fn every_overlay_survives_a_tiny_terminal() -> Result<(), TestError> {
        let app = app_naming_two();
        let mut crashed = Vec::new();
        for (name, render) in every_overlay() {
            for (w, h) in [(1u16, 1u16), (4, 3), (10, 5), (20, 8), (40, 10), (66, 12)] {
                // Each caught separately: a panic escaping `draw` is a real
                // panic, not an `Err`, so without this the first crash hides
                // every other one AND the message cannot say which overlay it
                // was.
                let app_ref = &app;
                let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || -> Result<(), TestError> {
                        let mut terminal = Terminal::new(TestBackend::new(w, h))?;
                        let mut rendered: Result<(), TestError> = Ok(());
                        terminal.draw(|f| {
                            let a = f.area();
                            rendered = render(f, a, app_ref);
                        })?;
                        rendered?;
                        Ok(())
                    },
                ));
                if !matches!(ok, Ok(Ok(()))) {
                    crashed.push(format!("  {name} at {w}x{h}"));
                }
            }
        }
        assert!(
            crashed.is_empty(),
            "these overlays panic on a terminal too small for them. Resizing \
             a terminal is not an error case, and a panic takes the whole TUI \
             with it:\n{}",
            crashed.join("\n")
        );
        Ok(())
    }

    /// Every overlay draws inside the frame it was given.
    ///
    /// A centered popup computed from a constant can start past the right edge
    /// on a narrow frame. ratatui clips rather than crashing, so the symptom
    /// is a dialog that is simply not there — which reads as the key having
    /// done nothing.
    #[test]
    fn every_overlay_draws_something_inside_the_frame() -> Result<(), TestError> {
        let app = app_naming_two();
        for (name, render) in every_overlay() {
            let mut terminal = Terminal::new(TestBackend::new(100, 40))?;
            let mut rendered: Result<(), TestError> = Ok(());
            terminal.draw(|f| {
                let a = f.area();
                rendered = render(f, a, &app);
            })?;
            rendered?;
            let drawn = content_lines(terminal.backend().buffer())?;
            assert!(
                !drawn.is_empty(),
                "the {name} overlay drew no text at all inside a 100x40 \
                 frame; a popup that renders nothing reads as a key that did \
                 nothing"
            );
        }
        Ok(())
    }

    // ── crashes ────────────────────────────────────────────────────
    //
    // A panic takes the entire TUI down mid-capture. On 2026-09-01 two
    // popups did exactly that -- the settings popup below six rows, and the
    // filter popup at sizes as ordinary as 66x12 -- because their rows were
    // computed from a constant height and `Buffer::set_string` panics on an
    // out-of-bounds index. Nothing caught it: the popups rendered fine at the
    // sizes anyone happened to test, and resizing a terminal is not something
    // a test does unless it is told to.
    //
    // Every write in `src/tui/` now goes through `set_string_clipped`, and
    // these gates hold that in place from three directions: the helper itself
    // is correct, nothing bypasses it, and every overlay survives every size.

    /// The guard declines every write that starts outside its area.
    ///
    /// Each case is a different way to be out of bounds, and the answer to
    /// all of them is to draw nothing rather than to panic.
    #[test]
    fn set_string_clipped_declines_every_out_of_bounds_write() -> Result<(), TestError> {
        let area = Rect::new(2, 2, 6, 3); // x 2..8, y 2..5
        for (x, y, what) in [
            (2u16, 5u16, "one row below"),
            (2, 99, "far below"),
            (8, 2, "one column past the right"),
            (99, 2, "far right"),
            (1, 2, "one column left of the area"),
            (2, 1, "one row above"),
            (0, 0, "the origin, outside this area"),
            (u16::MAX, u16::MAX, "the far corner"),
        ] {
            let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 20, 10));
            set_string_clipped(&mut buf, area, x, y, "XXXX", Style::default());
            let painted: String = (0..10)
                .flat_map(|yy| (0..20).map(move |xx| (xx, yy)))
                .filter_map(|(xx, yy)| buf.cell((xx, yy)).map(|c| c.symbol().to_string()))
                .collect();
            assert!(
                !painted.contains('X'),
                "a write {what} was drawn anyway; the guard must decline \
                 rather than panic OR paint"
            );
        }
        Ok(())
    }

    /// A write that starts inside is truncated at the right edge.
    ///
    /// The other half. Declining an out-of-bounds START is not enough: a long
    /// value beginning one column inside would run through the border and out
    /// of the buffer.
    #[test]
    fn set_string_clipped_truncates_at_the_right_edge() -> Result<(), TestError> {
        let area = Rect::new(2, 2, 6, 3);
        let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 20, 10));
        set_string_clipped(&mut buf, area, 6, 3, "ABCDEFGHIJ", Style::default());

        // Columns 6 and 7 are the last two inside the area.
        assert_eq!(
            buf.cell((6, 3))
                .ok_or("the cell lies inside the buffer")?
                .symbol(),
            "A"
        );
        assert_eq!(
            buf.cell((7, 3))
                .ok_or("the cell lies inside the buffer")?
                .symbol(),
            "B"
        );
        // Column 8 is outside it and must be untouched.
        assert_eq!(
            buf.cell((8, 3))
                .ok_or("the cell lies inside the buffer")?
                .symbol(),
            " ",
            "the write ran past the right edge of its area and into whatever \
             is drawn there -- a border, or another widget"
        );
        Ok(())
    }

    /// A zero-sized area accepts nothing.
    ///
    /// The degenerate case a saturating subtraction produces on a 1x1
    /// terminal, where `inner` of a bordered block has no cells at all.
    #[test]
    fn set_string_clipped_accepts_nothing_into_a_zero_sized_area() -> Result<(), TestError> {
        for area in [
            Rect::new(0, 0, 0, 0),
            Rect::new(3, 3, 0, 5),
            Rect::new(3, 3, 5, 0),
        ] {
            let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 20, 10));
            set_string_clipped(&mut buf, area, area.x, area.y, "XXXX", Style::default());
            let painted: String = (0..10)
                .flat_map(|yy| (0..20).map(move |xx| (xx, yy)))
                .filter_map(|(xx, yy)| buf.cell((xx, yy)).map(|c| c.symbol().to_string()))
                .collect();
            assert!(
                !painted.contains('X'),
                "an area of {}x{} has no cells and accepted a write",
                area.width,
                area.height
            );
        }
        Ok(())
    }

    /// Multibyte text is truncated on a character boundary.
    ///
    /// Truncating a UTF-8 string by BYTES panics on a boundary. Every SIP
    /// capture this tool is pointed at can carry a non-ASCII display name, so
    /// this is a routine input, not an exotic one.
    #[test]
    fn set_string_clipped_truncates_multibyte_without_panicking() -> Result<(), TestError> {
        let area = Rect::new(0, 0, 4, 1);
        for text in [
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
            "\u{4f60}\u{597d}\u{4e16}\u{754c}",
            "a\u{e9}b\u{4f60}c",
        ] {
            let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 10, 2));
            set_string_clipped(&mut buf, area, 0, 0, text, Style::default());
        }
        Ok(())
    }

    /// Nothing in the TUI writes through the unguarded call.
    ///
    /// The source gate. The helper being correct is worthless if a renderer
    /// added next month calls `Buffer::set_string` directly -- which is the
    /// obvious thing to reach for, and what all 42 existing call sites did.
    #[test]
    fn no_tui_code_writes_through_the_unguarded_set_string() -> Result<(), TestError> {
        let mut offenders = Vec::new();
        let mut scanned = 0;
        for (name, src) in [
            ("render/popups.rs", include_str!("popups.rs")),
            ("call_list.rs", include_str!("../call_list.rs")),
            (
                "call_flow/render.rs",
                include_str!("../call_flow/render.rs"),
            ),
        ] {
            scanned += 1;
            for (n, line) in src.lines().enumerate() {
                let l = line.trim();
                if l.starts_with("//") {
                    continue;
                }
                // `set_stringn` takes a max width and is bounded already; the
                // helper's own body is where the guarded call lives.
                if l.contains(".set_string(") && !l.contains("set_stringn") {
                    offenders.push(format!("  {name}:{}: {l}", n + 1));
                }
            }
        }
        assert!(scanned >= 3, "the scan read {scanned} file(s); it is wrong");
        assert!(
            offenders.is_empty(),
            "these write through `Buffer::set_string`, which PANICS on an \
             out-of-bounds index and took the TUI down on 2026-09-01. Use \
             `set_string_clipped`, which declines instead:\n{}",
            offenders.join("\n")
        );
        Ok(())
    }

    /// Every overlay survives every terminal size worth having.
    ///
    /// An exhaustive sweep rather than a handful of sizes, because the two
    /// crashes found here appeared at 4x3 and at 66x12 -- one absurd, one
    /// completely ordinary -- and no sampled list would have contained both.
    #[test]
    fn every_overlay_survives_an_exhaustive_size_sweep() -> Result<(), TestError> {
        let app = app_naming_two();
        let mut crashed = Vec::new();
        for (name, render) in every_overlay() {
            for w in 1u16..=90 {
                for h in [1u16, 2, 3, 5, 8, 12, 20, 30] {
                    let app_ref = &app;
                    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                        || -> Result<(), TestError> {
                            let mut t = Terminal::new(TestBackend::new(w, h))?;
                            let mut rendered: Result<(), TestError> = Ok(());
                            t.draw(|f| {
                                let a = f.area();
                                rendered = render(f, a, app_ref);
                            })?;
                            rendered?;
                            Ok(())
                        },
                    ));
                    if !matches!(ok, Ok(Ok(()))) {
                        crashed.push(format!("  {name} at {w}x{h}"));
                    }
                }
            }
        }
        assert!(
            crashed.is_empty(),
            "{} overlay/size combination(s) panic. A panic takes the whole \
             TUI down, and resizing a terminal is not an error case:\n{}",
            crashed.len(),
            crashed
                .iter()
                .take(20)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        Ok(())
    }

    /// Overlays survive content far longer than anything they were sized for.
    ///
    /// The other axis. A popup can be given a 39-character IPv6 address, a
    /// long validation error and a long name at once, on a small terminal --
    /// which is the combination a constant width was never chosen for.
    #[test]
    fn overlays_survive_extreme_content_on_a_small_terminal() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.name_dialog.targets = (0..8)
            .map(|i| NameTarget {
                ip: format!("2001:0db8:85a3:0000:0000:8a2e:0370:{i:04x}"),
                name: "x".repeat(200),
            })
            .collect();
        app.name_dialog.error = Some("e".repeat(300));
        app.save.path = "/".to_string() + &"deep/".repeat(60);

        let mut crashed = Vec::new();
        for (name, render) in every_overlay() {
            for (w, h) in [(1u16, 1u16), (8, 4), (20, 6), (40, 10), (80, 24), (120, 40)] {
                let app_ref = &app;
                let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || -> Result<(), TestError> {
                        let mut t = Terminal::new(TestBackend::new(w, h))?;
                        let mut rendered: Result<(), TestError> = Ok(());
                        t.draw(|f| {
                            let a = f.area();
                            rendered = render(f, a, app_ref);
                        })?;
                        rendered?;
                        Ok(())
                    },
                ));
                if !matches!(ok, Ok(Ok(()))) {
                    crashed.push(format!("  {name} at {w}x{h}"));
                }
            }
        }
        assert!(
            crashed.is_empty(),
            "overlays panic on oversized content:\n{}",
            crashed.join("\n")
        );
        Ok(())
    }

    /// The sweep is actually drawing something.
    ///
    /// Anti-vacuity for every crash gate above. A render that silently drew
    /// nothing would survive every size in the sweep and prove nothing at all
    /// -- which is the same shape as the bug the sweep is looking for.
    #[test]
    fn the_crash_sweep_renders_real_content() -> Result<(), TestError> {
        let app = app_naming_two();
        for (name, render) in every_overlay() {
            let mut t = Terminal::new(TestBackend::new(120, 40))?;
            let mut rendered: Result<(), TestError> = Ok(());
            t.draw(|f| {
                let a = f.area();
                rendered = render(f, a, &app);
            })?;
            rendered?;
            let drawn = content_lines(t.backend().buffer())?;
            assert!(
                drawn.len() >= 2,
                "the {name} overlay drew {} line(s) of content at 120x40, so \
                 the size sweep is exercising almost nothing",
                drawn.len()
            );
        }
        Ok(())
    }

    /// An empty save path renders the popup (block cursor branch) without
    /// panicking.
    #[test]
    fn render_save_popup_empty_path_shows_cursor() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.save.path.clear();
        app.save.cursor = 0;
        let mut terminal = Terminal::new(TestBackend::new(90, 30))?;
        terminal.draw(|frame| {
            let area = frame.area();
            render_save_popup(frame, area, &app);
        })?;
        // Should not panic with empty path; popup title present.
        let buf = terminal.backend().buffer();
        let mut found = false;
        for y in 0..buf.area.height {
            let mut row = String::new();
            for x in 0..buf.area.width {
                row.push_str(
                    buf.cell((x, y))
                        .ok_or("the cell lies inside the buffer")?
                        .symbol(),
                );
            }
            if row.contains("Save capture") {
                found = true;
            }
        }
        assert!(found);
        Ok(())
    }

    /// A cursor in the middle of the path exercises the split-span
    /// (before/cursor/after) branch without panicking.
    #[test]
    fn render_save_popup_cursor_mid_string() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.save.path = "abcdef".to_string();
        app.save.cursor = 3; // cursor in the middle
        let mut terminal = Terminal::new(TestBackend::new(90, 30))?;
        terminal.draw(|frame| {
            let area = frame.area();
            render_save_popup(frame, area, &app);
        })?;
        // Renders without panic; reaches the mid-string cursor branch.
        Ok(())
    }

    /// An empty entry list shows the "(no matching pcap files)" notice.
    #[test]
    fn render_file_open_browser_empty_and_populated() -> Result<(), TestError> {
        // Empty entries → "(no matching pcap files)" path.
        let mut app = App::new_test();
        app.file_open.entries.clear();
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        terminal.draw(|frame| {
            let area = frame.area();
            let inner = centered_popup(area, 80, 22);
            render_file_open_browser(frame, inner, &app);
        })?;
        let buf = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(
                    buf.cell((x, y))
                        .ok_or("the cell lies inside the buffer")?
                        .symbol(),
                );
            }
            text.push('\n');
        }
        assert!(text.contains("no matching pcap files"));
        Ok(())
    }

    /// A typed filter replaces the hint line with "Filter: <text>".
    #[test]
    fn render_file_open_browser_with_filter() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.file_open.filter = "abc".to_string();
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        terminal.draw(|frame| {
            let area = frame.area();
            let inner = centered_popup(area, 80, 22);
            render_file_open_browser(frame, inner, &app);
        })?;
        let buf = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(
                    buf.cell((x, y))
                        .ok_or("the cell lies inside the buffer")?
                        .symbol(),
                );
            }
            text.push('\n');
        }
        assert!(text.contains("Filter: abc"));
        Ok(())
    }

    /// The manual variant renders both the empty-path and mid-path cursor
    /// branches and shows the Path label.
    #[test]
    fn render_file_open_manual_empty_and_with_path() -> Result<(), TestError> {
        // Empty path branch.
        let mut app = App::new_test();
        app.file_open.path.clear();
        app.file_open.cursor = 0;
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        terminal.draw(|frame| {
            let area = frame.area();
            let inner = centered_popup(area, 80, 22);
            render_file_open_manual(frame, inner, &app);
        })?;

        // Cursor mid-path branch.
        app.file_open.path = "/tmp/a.pcap".to_string();
        app.file_open.cursor = 4;
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        terminal.draw(|frame| {
            let area = frame.area();
            let inner = centered_popup(area, 80, 22);
            render_file_open_manual(frame, inner, &app);
        })?;
        let buf = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(
                    buf.cell((x, y))
                        .ok_or("the cell lies inside the buffer")?
                        .symbol(),
                );
            }
            text.push('\n');
        }
        assert!(text.contains("Path:"));
        Ok(())
    }

    // ── render_status_line2/3 direct (non-call-flow branch) ────────

    /// A focused field shows label, value and cursor; an unfocused field
    /// truncates a value longer than the field width.
    #[test]
    fn render_filter_text_field_focused_and_unfocused() -> Result<(), TestError> {
        let theme = Theme::default();

        let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 60, 1));
        let field = FilterTextField {
            label: "From: ",
            value: "alice",
            field_width: 20,
            focused: true,
            cursor_pos: 2,
            placeholder: "",
        };
        render_filter_text_field(&mut buf, 0, 0, &field, &theme);
        let mut row = String::new();
        for x in 0..buf.area.width {
            row.push_str(
                buf.cell((x, 0))
                    .ok_or("the cell lies inside the buffer")?
                    .symbol(),
            );
        }
        assert!(row.contains("From:"));
        assert!(row.contains("alice"));

        // Unfocused branch with value longer than the field (truncation).
        let mut buf2 = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 60, 1));
        let field2 = FilterTextField {
            label: "To: ",
            value: "averylongvaluethatexceedsthefieldwidth",
            field_width: 12,
            focused: false,
            cursor_pos: 0,
            placeholder: "",
        };
        render_filter_text_field(&mut buf2, 0, 0, &field2, &theme);
        let mut row2 = String::new();
        for x in 0..buf2.area.width {
            row2.push_str(
                buf2.cell((x, 0))
                    .ok_or("the cell lies inside the buffer")?
                    .symbol(),
            );
        }
        assert!(row2.contains("To:"));
        Ok(())
    }

    /// An empty field shows its placeholder (the format it wants), muted; a
    /// field with a value never does. The After/Before fields took an RFC 3339
    /// timestamp and gave no hint of the format.
    #[test]
    fn an_empty_field_shows_its_placeholder() -> Result<(), TestError> {
        let theme = Theme::default();
        let row_of = |value: &str, focused: bool| {
            let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 60, 1));
            let field = FilterTextField {
                label: "After: ",
                value,
                field_width: 30,
                focused,
                cursor_pos: 0,
                placeholder: "2026-07-07T08:00:00Z",
            };
            render_filter_text_field(&mut buf, 0, 0, &field, &theme);
            (0..60)
                .map(|x| {
                    buf.cell((x, 0))
                        .map(|c| c.symbol().to_string())
                        .ok_or("a column inside the 60-wide buffer has a cell")
                })
                .collect::<Result<String, _>>()
        };
        assert!(row_of("", false)?.contains("2026-07-07T08:00:00Z"));
        assert!(row_of("", true)?.contains("2026-07-07T08:00:00Z"));
        assert!(!row_of("x", false)?.contains("2026-07-07"));
        Ok(())
    }

    /// The settings popup speaks in the same words as the rest of the TUI:
    /// "Delta from previous", not the enum name `DeltaPrev`; "Detail pane",
    /// not "Raw Preview"; On/Off, not ON/OFF.
    #[test]
    fn settings_values_are_words() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.active_popup = Some(Popup::SettingsDialog);
        let mut terminal = Terminal::new(TestBackend::new(100, 30))?;
        terminal.draw(|frame| render_settings_popup(frame, Rect::new(0, 0, 100, 30), &app))?;
        let text = frame_text(terminal.backend().buffer())?;
        for needle in ["[Delta from previous]", "Detail pane:", "[On]", "[Hidden]"] {
            assert!(text.contains(needle), "{needle:?} missing:\n{text}");
        }
        for stale in ["DeltaPrev", "Raw Preview", "[ON]", "[None]"] {
            assert!(!text.contains(stale), "{stale:?} is back:\n{text}");
        }
        Ok(())
    }

    /// A block cursor sitting on a multibyte character renders that whole
    /// character without panicking on a `cursor..cursor + 1` byte slice.
    #[test]
    fn render_filter_text_field_multibyte_cursor_no_panic() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 60, 1));
        let field = FilterTextField {
            label: "F: ",
            value: "héllo",
            field_width: 20,
            focused: true,
            cursor_pos: 1, // on the two-byte 'é'
            placeholder: "",
        };
        render_filter_text_field(&mut buf, 0, 0, &field, &theme);
        let mut row = String::new();
        for x in 0..buf.area.width {
            row.push_str(
                buf.cell((x, 0))
                    .ok_or("the cell lies inside the buffer")?
                    .symbol(),
            );
        }
        assert!(row.contains('h'), "field content missing: {row}");
        Ok(())
    }

    /// A cursor past the visible field width must not build an inverted
    /// (start > end) slice range for the after-cursor text.
    #[test]
    fn render_filter_text_field_cursor_beyond_inner_width_no_panic() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 60, 1));
        let field = FilterTextField {
            label: "F: ",
            value: "abcdefghijklmnopqrst",
            field_width: 10, // inner width 8, cursor well beyond it
            focused: true,
            cursor_pos: 10,
            placeholder: "",
        };
        render_filter_text_field(&mut buf, 0, 0, &field, &theme);
        Ok(())
    }

    /// Unfocused truncation of a value whose display cut lands inside a
    /// multibyte character backs up to the previous boundary, not a panic.
    #[test]
    fn render_filter_text_field_unfocused_multibyte_truncation_no_panic() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 60, 1));
        let field = FilterTextField {
            label: "F: ",
            value: "éééééééééé", // 10 chars, 20 bytes
            field_width: 11,     // inner width 9 — mid-character in bytes
            focused: false,
            cursor_pos: 0,
            placeholder: "",
        };
        render_filter_text_field(&mut buf, 0, 0, &field, &theme);
        Ok(())
    }

    /// The file-open manual path renders a block cursor on a multibyte
    /// character without panicking on a `cursor..cursor + 1` byte slice.
    #[test]
    fn render_file_open_manual_multibyte_cursor_no_panic() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.file_open.path = "/tmp/café.pcap".to_string();
        app.file_open.cursor = app.file_open.path.find('é').ok_or("the path contains é")?;
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        terminal.draw(|frame| {
            let area = frame.area();
            let inner = centered_popup(area, 80, 22);
            render_file_open_manual(frame, inner, &app);
        })?;
        Ok(())
    }

    /// The save-dialog path renders a block cursor on a multibyte character
    /// without panicking on a `cursor..cursor + 1` byte slice.
    #[test]
    fn render_save_popup_multibyte_cursor_no_panic() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.save.path = "/tmp/café.pcap".to_string();
        app.save.cursor = app.save.path.find('é').ok_or("the path contains é")?;
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        terminal.draw(|frame| {
            let area = frame.area();
            render_save_popup(frame, area, &app);
        })?;
        Ok(())
    }

    /// A cursor at `value.len()` paints the trailing block cursor without
    /// panicking.
    #[test]
    fn render_filter_text_field_cursor_at_end() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 60, 1));
        let field = FilterTextField {
            label: "F: ",
            value: "ab",
            field_width: 20,
            focused: true,
            cursor_pos: 2, // at end == value.len()
            placeholder: "",
        };
        render_filter_text_field(&mut buf, 0, 0, &field, &theme);
        // Renders block cursor at end without panic.
        Ok(())
    }

    /// A field narrower than its two brackets must not underflow
    /// `field_width - 2` (which panics in debug, wraps in release). Covers
    /// `field_width` values below 2, including a focused zero-width field
    /// that also exercises the closing-bracket position arithmetic.
    #[test]
    fn render_filter_text_field_narrow_no_underflow() -> Result<(), TestError> {
        let theme = Theme::default();
        for field_width in [0u16, 1, 2] {
            for focused in [false, true] {
                let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 20, 1));
                let field = FilterTextField {
                    label: "F: ",
                    value: "abc",
                    field_width,
                    focused,
                    cursor_pos: 1,
                    placeholder: "",
                };
                // Would panic with "attempt to subtract with overflow" before
                // the saturating guard.
                render_filter_text_field(&mut buf, 0, 0, &field, &theme);
            }
        }
        Ok(())
    }

    /// The popup has a Named field and, while it is empty, lists the names
    /// `[filters]` defines, so an operator does not have to remember them.
    #[test]
    fn the_filter_popup_offers_the_defined_names() -> Result<(), TestError> {
        let theme = Theme::default();
        let state = FilterDialogState {
            known_names: vec!["sales".to_string(), "west".to_string()],
            ..FilterDialogState::default()
        };
        let mut terminal = Terminal::new(TestBackend::new(80, 30))?;
        terminal.draw(|frame| {
            let area = frame.area();
            render_filter_popup(frame, area, &state, &theme);
        })?;
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(text.contains("Named filter:"), "{text}");
        assert!(text.contains("sales, west"), "{text}");
        Ok(())
    }

    /// The whole filter popup must render without underflowing `iw - 4`
    /// (the separator width) on a sub-6-column terminal, where
    /// `centered_popup` clamps the popup to a tiny inner width.
    #[test]
    fn render_filter_popup_narrow_terminal_no_underflow() -> Result<(), TestError> {
        let theme = Theme::default();
        let state = FilterDialogState::default();
        for w in [1u16, 3, 5, 6] {
            let mut terminal = Terminal::new(TestBackend::new(w, 24))?;
            // Would panic in `iw - 4` (and the text fields' `field_width - 2`)
            // before the saturating guards.
            terminal.draw(|frame| {
                let area = frame.area();
                render_filter_popup(frame, area, &state, &theme);
            })?;
        }
        Ok(())
    }

    // ── The filter popup's one-line notice and refusal ────────────────

    /// The dialog's key line while no prompt is open.
    const KEY_LINE: &str =
        "  Tab move \u{b7} Enter apply \u{b7} Esc cancel \u{b7} F1 fields \u{b7} F2 save";

    /// The buttons row of the 76-column dialog: `[ Filter ]` at column 5,
    /// `[ Cancel ]` at column 42.
    fn buttons_76() -> String {
        format!("{}[ Filter ]{}[ Cancel ]", " ".repeat(5), " ".repeat(27))
    }

    /// The refusal of a name `[filters]` already holds.
    const DUPLICATE: &str = "[filters] already defines 'bigcalls'; choose another name, \
                             or edit that entry in the config file";

    /// A path of 62 characters: it fits a 70-column row alone, not after
    /// "Saved @bigcalls to".
    const PATH_62: &str = "/srv/example/voice-operations/shared/sipnab/site-a/sipnab.toml";

    /// The filter popup drawn alone at `w` x `h`: each inner row (inside
    /// the border), trimmed at the end, and whether the border is whole.
    fn filter_inner_rows(
        state: &FilterDialogState,
        w: u16,
        h: u16,
    ) -> Result<(Vec<String>, bool), TestError> {
        let theme = Theme::default();
        let mut terminal = Terminal::new(TestBackend::new(w, h))?;
        terminal.draw(|frame| {
            let area = frame.area();
            render_filter_popup(frame, area, state, &theme);
        })?;
        let popup = centered_popup(Rect::new(0, 0, w, h), 76, 23);
        let inner = Block::default().borders(Borders::ALL).inner(popup);
        let buf = terminal.backend().buffer();
        let symbol = |x: u16, y: u16| buf.cell((x, y)).map_or(" ", |c| c.symbol()).to_owned();
        let mut rows = Vec::new();
        let mut border_whole = true;
        for y in inner.y..inner.y + inner.height {
            let row: String = (inner.x..inner.x + inner.width)
                .map(|x| symbol(x, y))
                .collect();
            rows.push(row.trim_end().to_owned());
            border_whole &= symbol(popup.x, y) == "\u{2502}"
                && symbol(popup.x + popup.width - 1, y) == "\u{2502}";
        }
        Ok((rows, border_whole))
    }

    /// `text` without its white space, to find a wrapped message whole.
    fn squash(text: &str) -> String {
        text.chars().filter(|c| !c.is_whitespace()).collect()
    }

    /// A state with `notice` shown.
    fn with_notice(notice: &str) -> FilterDialogState {
        FilterDialogState {
            notice: Some(notice.to_owned()),
            ..FilterDialogState::default()
        }
    }

    /// A state with the "Save as" prompt open at `name` and `error` shown.
    fn with_refusal(name: &str, error: &str) -> FilterDialogState {
        FilterDialogState {
            save_name: Some(name.to_owned()),
            error: Some(error.to_owned()),
            ..FilterDialogState::default()
        }
    }

    // success

    /// Snapshot, 76 columns: a notice that fits stays on its one row,
    /// between the buttons and the key line.
    #[test]
    fn a_short_notice_keeps_its_row_at_76_columns() -> Result<(), TestError> {
        let state = with_notice("Saved @big to ~/.config/sipnab/sipnab.toml");
        let (rows, border) = filter_inner_rows(&state, 80, 24)?;
        assert_eq!(
            rows[17..],
            [
                buttons_76().as_str(),
                "  Saved @big to ~/.config/sipnab/sipnab.toml",
                KEY_LINE,
                "",
            ],
            "bottom rows:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// Snapshot, 76 columns: a notice longer than the row wraps onto the
    /// next, and the key line moves down one row.
    #[test]
    fn a_long_notice_wraps_at_76_columns() -> Result<(), TestError> {
        let state = with_notice(&format!("Saved @bigcalls to {PATH_62}"));
        let (rows, border) = filter_inner_rows(&state, 80, 24)?;
        assert_eq!(
            rows[17..],
            [
                buttons_76(),
                "  Saved @bigcalls to".to_owned(),
                format!("  {PATH_62}"),
                KEY_LINE.to_owned(),
            ],
            "bottom rows:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// Snapshot, 76 columns: the duplicate-name refusal wraps whole, and
    /// the prompt stays below it.
    #[test]
    fn the_duplicate_refusal_wraps_at_76_columns() -> Result<(), TestError> {
        let state = with_refusal("bigcalls", DUPLICATE);
        let (rows, border) = filter_inner_rows(&state, 80, 24)?;
        assert_eq!(
            rows[17..],
            [
                buttons_76().as_str(),
                "  \u{26a0} [filters] already defines 'bigcalls'; choose another name, or edit",
                "  that entry in the config file",
                "  Save as: @bigcalls\u{2581} \u{b7} Enter save \u{b7} Esc back",
            ],
            "bottom rows:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// Snapshot, at the dialog's minimum size (the TUI's 40-column
    /// minimum, 24 rows): the refusal takes the rows above the prompt it
    /// needs, the buttons' and the last method row's, and is whole.
    #[test]
    fn the_duplicate_refusal_is_whole_at_the_minimum_size() -> Result<(), TestError> {
        let state = with_refusal("bigcalls", DUPLICATE);
        let (rows, border) = filter_inner_rows(&state, 40, 24)?;
        assert_eq!(
            rows[14..],
            [
                "  SUBSCRIBE [*]     MESSAGE   [*]",
                "  \u{26a0} [filters] already defines",
                "  'bigcalls'; choose another name,",
                "  or edit that entry in the config",
                "  file",
                "  Save as: @bigcalls\u{2581} \u{b7} Enter save",
                "  Esc back",
            ],
            "bottom rows:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// Snapshot, at the minimum size: a saved notice with a long path is
    /// whole, the path on rows of its own.
    #[test]
    fn a_long_notice_is_whole_at_the_minimum_size() -> Result<(), TestError> {
        let state = with_notice(&format!("Saved @bigcalls to {PATH_62}"));
        let (rows, border) = filter_inner_rows(&state, 40, 24)?;
        assert_eq!(
            rows[15..],
            [
                "  NOTIFY    [*]     REFER     [*]",
                "  Saved @bigcalls to",
                "  /srv/example/voice-operations/shar",
                "  ed/sipnab/site-a/sipnab.toml",
                "  Tab move \u{b7} Enter apply",
                "  Esc cancel \u{b7} F1 fields \u{b7} F2 save",
            ]
            .map(str::to_owned),
            "bottom rows:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// Snapshot, at the minimum size: the key line wraps between its keys,
    /// so `F1 fields` and `F2 save` are on the screen (they were cut at the
    /// edge).
    #[test]
    fn the_key_line_is_whole_at_the_minimum_size() -> Result<(), TestError> {
        let (rows, border) = filter_inner_rows(&FilterDialogState::default(), 40, 24)?;
        assert_eq!(
            rows[19..],
            [
                "  Tab move \u{b7} Enter apply",
                "  Esc cancel \u{b7} F1 fields \u{b7} F2 save",
            ],
            "bottom rows:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// Snapshot, at the minimum size: the "Save as" prompt wraps between
    /// its parts, so `Esc back` is on the screen.
    #[test]
    fn the_save_prompt_is_whole_at_the_minimum_size() -> Result<(), TestError> {
        let state = FilterDialogState {
            save_name: Some("bigcalls".to_owned()),
            ..FilterDialogState::default()
        };
        let (rows, border) = filter_inner_rows(&state, 40, 24)?;
        assert_eq!(
            rows[19..],
            [
                "  Save as: @bigcalls\u{2581} \u{b7} Enter save",
                "  Esc back",
            ],
            "bottom rows:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// Failure side, at the minimum size: a name too long for its row keeps
    /// its end and the cursor, with an ellipsis where its start was cut, and
    /// no row leaves the dialog.
    #[test]
    fn a_long_save_name_keeps_its_end_and_cursor_at_the_minimum_size() -> Result<(), TestError> {
        use unicode_width::UnicodeWidthStr as _;
        let name = format!("{}END", "a".repeat(40));
        let state = FilterDialogState {
            save_name: Some(name),
            ..FilterDialogState::default()
        };
        let (rows, border) = filter_inner_rows(&state, 40, 24)?;
        let field = rows
            .iter()
            .find(|r| r.starts_with("  Save as: @"))
            .ok_or_else(|| format!("no prompt row:\n{}", rows.join("\n")))?;
        assert!(
            field.starts_with("  Save as: @\u{2026}") && field.ends_with("END\u{2581}"),
            "the end and the cursor stay: {field:?}"
        );
        let inner = usize::from(
            Block::default()
                .borders(Borders::ALL)
                .inner(Rect::new(0, 0, 40, 24))
                .width,
        );
        for row in &rows {
            assert!(
                row.width() <= inner - 2,
                "a row wider than the text area: {row:?}"
            );
        }
        assert!(
            rows.iter().any(|r| r == "  Enter save \u{b7} Esc back"),
            "{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// Edge, pure: keys that fit one row stay on it, exactly at the width
    /// too; past it they wrap between keys; a key wider than the row is cut
    /// with an ellipsis.
    #[test]
    fn key_rows_wrap_between_keys_only() {
        let line = "ab \u{b7} cd \u{b7} ef";
        assert_eq!(key_rows(line, 12), vec![line.to_owned()], "exactly fits");
        assert_eq!(
            key_rows(line, 11),
            vec!["ab \u{b7} cd".to_owned(), "ef".to_owned()],
            "one short"
        );
        assert_eq!(
            key_rows("abcdefgh \u{b7} cd", 5),
            vec!["abcd\u{2026}".to_owned(), "cd".to_owned()],
            "a key wider than the row"
        );
        assert_eq!(
            key_rows("", 5),
            vec![String::new()],
            "no keys, one empty row"
        );
    }

    /// Edge, pure: the field shows the whole name when it fits, and the
    /// name's end when it does not.
    #[test]
    fn save_field_keeps_the_end_of_a_long_name() {
        assert_eq!(save_field("big", 20), "Save as: @big\u{2581}", "fits");
        assert_eq!(
            save_field("abcdefgh", 15),
            "Save as: @\u{2026}fgh\u{2581}",
            "cut at the start"
        );
        assert_eq!(
            save_field("abcde", 16),
            "Save as: @abcde\u{2581}",
            "exactly fits"
        );
    }

    /// The live test's terminal, 160 x 45: the refusal is whole.
    #[test]
    fn the_duplicate_refusal_is_whole_at_160_columns() -> Result<(), TestError> {
        let state = with_refusal("bigcalls", DUPLICATE);
        let (rows, border) = filter_inner_rows(&state, 160, 45)?;
        assert!(
            squash(&rows.join(" ")).contains(&squash(DUPLICATE)),
            "the whole refusal:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// A path wider than the row is broken across rows and every
    /// character of it is drawn.
    #[test]
    fn a_path_wider_than_the_row_is_drawn_whole() -> Result<(), TestError> {
        let path = format!("/srv/{}/sipnab.toml", "d".repeat(120));
        let notice = format!("Saved @x to {path}");
        let (rows, border) = filter_inner_rows(&with_notice(&notice), 80, 24)?;
        assert!(
            squash(&rows.join("")).contains(&squash(&notice)),
            "the whole notice:\n{}",
            rows.join("\n")
        );
        assert!(
            rows.iter().any(|r| r == KEY_LINE),
            "the key line is drawn:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    // failure

    /// A message longer than every row the dialog can give it is cut at
    /// the last of them with an ellipsis, and the key line is still drawn.
    #[test]
    fn a_message_too_long_for_the_dialog_ends_in_an_ellipsis() -> Result<(), TestError> {
        let notice = format!("Saved @x to /{}", "p".repeat(2_000));
        let (rows, border) = filter_inner_rows(&with_notice(&notice), 80, 24)?;
        let key = rows
            .iter()
            .position(|r| r == KEY_LINE)
            .ok_or_else(|| format!("no key line:\n{}", rows.join("\n")))?;
        assert!(
            rows[key - 1].ends_with('\u{2026}'),
            "the last message row ends in an ellipsis:\n{}",
            rows.join("\n")
        );
        assert!(
            rows[10].starts_with("  \u{2500}"),
            "the separator is not drawn over:\n{}",
            rows.join("\n")
        );
        assert_eq!(
            rows[11],
            "  Saved @x to",
            "the All row holds the message alone:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// Snapshot, 76 columns: a parser refusal with a hint keeps its
    /// layout, headline above the key line, hint below.
    #[test]
    fn a_parse_refusal_with_a_hint_keeps_its_rows() -> Result<(), TestError> {
        let state = FilterDialogState {
            error: Some(
                "unexpected input at position 34: '='\n  echo\n  ^\nhint: use == to compare"
                    .to_owned(),
            ),
            ..FilterDialogState::default()
        };
        let (rows, _) = filter_inner_rows(&state, 80, 24)?;
        assert_eq!(
            rows[17..],
            [
                buttons_76().as_str(),
                "  \u{26a0} unexpected input at position 34: '='",
                KEY_LINE,
                "  hint: use == to compare",
            ],
            "bottom rows:\n{}",
            rows.join("\n")
        );
        Ok(())
    }

    /// At the minimum size, a refusal that wraps keeps its hint: the
    /// headline, the key line and the hint are all drawn.
    #[test]
    fn a_wrapped_refusal_keeps_its_hint() -> Result<(), TestError> {
        let headline = "unknown field 'msg_cnt' in the expression; did you mean msg_count";
        let state = FilterDialogState {
            error: Some(format!("{headline}\nhint: see F1 for the fields")),
            ..FilterDialogState::default()
        };
        let (rows, _) = filter_inner_rows(&state, 40, 24)?;
        let joined = rows.join(" ");
        assert!(
            squash(&joined).contains(&squash(headline)),
            "{}",
            rows.join("\n")
        );
        assert_eq!(
            rows[20],
            "  hint: see F1 for the fields",
            "{}",
            rows.join("\n")
        );
        assert!(rows[18].starts_with("  Tab move"), "{}", rows.join("\n"));
        assert_eq!(
            rows[19],
            "  Esc cancel \u{b7} F1 fields \u{b7} F2 save",
            "{}",
            rows.join("\n")
        );
        Ok(())
    }

    /// A row a message takes shows no part of the buttons or methods it
    /// replaced.
    #[test]
    fn a_message_row_holds_nothing_it_replaced() -> Result<(), TestError> {
        let state = with_refusal("bigcalls", DUPLICATE);
        let (rows, _) = filter_inner_rows(&state, 40, 24)?;
        for row in &rows[16..20] {
            assert!(
                !row.contains('[') || row.contains("[filters]"),
                "a replaced row shows a button or a box: {row:?}"
            );
        }
        Ok(())
    }

    /// While a refusal is shown the notice is not: they share the rows.
    #[test]
    fn a_refusal_hides_the_notice() -> Result<(), TestError> {
        let state = FilterDialogState {
            notice: Some("Saved @big to /srv/sipnab.toml".to_owned()),
            error: Some("Nothing to save: every field is empty".to_owned()),
            ..FilterDialogState::default()
        };
        let (rows, _) = filter_inner_rows(&state, 80, 24)?;
        assert!(
            !rows.iter().any(|r| r.contains("Saved @big")),
            "{}",
            rows.join("\n")
        );
        assert_eq!(
            rows[18],
            "  \u{26a0} Nothing to save: every field is empty",
            "{}",
            rows.join("\n")
        );
        Ok(())
    }

    // edge

    /// A notice exactly as wide as the row stays on one row.
    #[test]
    fn a_notice_exactly_the_rows_width_is_one_row() -> Result<(), TestError> {
        let notice = format!("Saved @x to /{}", "a".repeat(70 - 13));
        assert_eq!(notice.chars().count(), 70, "the fixture is 70 wide");
        let (rows, _) = filter_inner_rows(&with_notice(&notice), 80, 24)?;
        assert_eq!(rows[18], format!("  {notice}"), "{}", rows.join("\n"));
        assert_eq!(rows[19], KEY_LINE, "{}", rows.join("\n"));
        Ok(())
    }

    /// One column more than the row wraps to two.
    #[test]
    fn a_notice_one_wider_than_the_row_is_two_rows() -> Result<(), TestError> {
        let notice = format!("Saved @x to /{}", "a".repeat(71 - 13));
        let (rows, _) = filter_inner_rows(&with_notice(&notice), 80, 24)?;
        assert_eq!(rows[20], KEY_LINE, "{}", rows.join("\n"));
        assert!(
            squash(&rows[18..20].join("")).contains(&squash(&notice)),
            "{}",
            rows.join("\n")
        );
        Ok(())
    }

    /// Wide characters are measured in columns: no message row is wider
    /// than the dialog's text area, and the border is whole.
    #[test]
    fn wide_characters_wrap_by_columns() -> Result<(), TestError> {
        let notice = format!("Saved @x to /srv/{}/sipnab.toml", "\u{8a2d}".repeat(50));
        let (rows, border) = filter_inner_rows(&with_notice(&notice), 80, 24)?;
        assert!(
            squash(&rows.join("")).contains(&squash(&notice)),
            "{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole:\n{}", rows.join("\n"));
        Ok(())
    }

    /// On the TUI's smallest terminal (40 x 6) a long message neither
    /// panics nor leaves the popup.
    #[test]
    fn the_smallest_terminal_draws_without_panic() -> Result<(), TestError> {
        let state = with_refusal("bigcalls", DUPLICATE);
        let (rows, border) = filter_inner_rows(&state, 40, 6)?;
        assert_eq!(rows.len(), 4, "four inner rows");
        assert!(border, "the border is whole");
        Ok(())
    }

    /// On a short terminal (80 x 16) the message stays below the
    /// separator and inside the popup.
    #[test]
    fn a_short_terminal_keeps_the_message_below_the_separator() -> Result<(), TestError> {
        let state = with_notice(&format!("Saved @bigcalls to {PATH_62}"));
        let (rows, border) = filter_inner_rows(&state, 80, 16)?;
        assert_eq!(rows.len(), 14, "fourteen inner rows");
        assert!(
            rows[10].starts_with("  \u{2500}"),
            "the separator is kept:\n{}",
            rows.join("\n")
        );
        assert_eq!(
            rows[11..],
            [
                "  Saved @bigcalls to".to_owned(),
                format!("  {PATH_62}"),
                KEY_LINE.to_owned(),
            ],
            "bottom rows:\n{}",
            rows.join("\n")
        );
        assert!(border, "the border is whole");
        Ok(())
    }

    /// Popups narrower than the margins draw a long message without
    /// underflow.
    #[test]
    fn a_long_message_on_a_sliver_does_not_panic() -> Result<(), TestError> {
        let state = with_refusal("bigcalls", DUPLICATE);
        for w in [1u16, 3, 5, 6, 7] {
            filter_inner_rows(&state, w, 24)?;
        }
        Ok(())
    }

    /// The layout itself: a one-row message keeps its natural row, with the
    /// key line below it and the hint below that.
    #[test]
    fn the_layout_keeps_a_one_row_message_on_its_row() -> Result<(), TestError> {
        let rows = filter_bottom_rows(Some("short"), Some("hint: h"), "k", 70, 12, 19, 22);
        assert_eq!(
            rows,
            FilterBottomRows {
                top: 19,
                message: vec!["short".to_owned()],
                hint: Some("hint: h".to_owned()),
                keys: vec!["k".to_owned()],
            },
            "the natural rows"
        );
        assert_eq!(rows.key_y(), 20, "the key line below");
        assert_eq!(rows.hint_y(), 21, "the hint below the key line");
        Ok(())
    }

    /// The layout leaves out a hint there is no row for, rather than
    /// returning one that cannot be drawn.
    #[test]
    fn the_layout_drops_a_hint_without_a_row() -> Result<(), TestError> {
        let long = "word ".repeat(200);
        let rows = filter_bottom_rows(Some(&long), Some("hint: h"), "k", 20, 12, 19, 22);
        assert_eq!(rows.hint, None, "no row for the hint");
        assert_eq!(rows.top, 12, "from the first row");
        assert_eq!(rows.message.len(), 9, "every row but the key line's");
        assert_eq!(rows.key_y(), 21, "the key line on the last row");
        Ok(())
    }

    /// The layout never starts above `first`, and no row is wider than
    /// `room`.
    #[test]
    fn the_layout_stays_below_first_and_within_room() -> Result<(), TestError> {
        use unicode_width::UnicodeWidthStr as _;
        for bottom in 13..=30u16 {
            let rows = filter_bottom_rows(
                Some(&"ab ".repeat(90)),
                None,
                "Tab move \u{b7} Enter apply \u{b7} Esc cancel",
                12,
                12,
                19,
                bottom,
            );
            assert!(rows.top >= 12, "bottom {bottom}: top {}", rows.top);
            for line in rows.message.iter().chain(&rows.keys) {
                assert!(line.width() <= 12, "bottom {bottom}: {line:?}");
            }
        }
        Ok(())
    }

    // ── The command-line popup (`Y`) ───────────────────────────────

    /// The rows of `command`'s popup drawn alone at `w` x `h`.
    fn command_popup_rows(command: &str, w: u16, h: u16) -> Result<Vec<String>, TestError> {
        let theme = Theme::default();
        let mut terminal = Terminal::new(TestBackend::new(w, h))?;
        terminal.draw(|frame| render_command_line_popup(frame, frame.area(), command, &theme))?;
        let buf = terminal.backend().buffer();
        let mut rows = Vec::new();
        for y in 0..buf.area.height {
            let mut row = String::new();
            for x in 0..buf.area.width {
                row.push_str(buf.cell((x, y)).map_or(" ", |c| c.symbol()));
            }
            rows.push(row);
        }
        Ok(rows)
    }

    /// The text inside the popup's border, row by row, the margin removed.
    fn inside(rows: &[String]) -> Vec<String> {
        rows.iter()
            .filter_map(|r| {
                let start = r.find('\u{2502}')?;
                let end = r.rfind('\u{2502}')?;
                (end > start).then(|| r[start + '\u{2502}'.len_utf8()..end].to_string())
            })
            .collect()
    }

    /// A command wider than the popup is wrapped, and every character of it
    /// is drawn, in order.
    #[test]
    fn the_command_popup_draws_every_character_wrapped() -> Result<(), TestError> {
        let command = format!(
            "sipnab -I /cases/a.pcap --filter 'payload =~ '\\''{}'\\'' AND msg_count > 5'",
            "X-Foo".repeat(30)
        );
        let rows = command_popup_rows(&command, 80, 24)?;
        let body: Vec<String> = inside(&rows);
        // Each row is one margin column, the text, and one margin column; a
        // full row's text is exactly that wide, spaces at its end included.
        let joined: String = body
            .iter()
            .map(|r| {
                let width = r.chars().count().saturating_sub(2);
                r.chars().skip(1).take(width).collect::<String>()
            })
            .collect();
        assert!(
            joined.contains(&command),
            "the command is drawn whole:\n{}",
            rows.join("\n")
        );
        assert!(
            body.iter().filter(|r| r.contains("X-Foo")).count() > 1,
            "it wraps onto several rows:\n{}",
            rows.join("\n")
        );
        Ok(())
    }

    /// The popup has a title and names the keys that close it.
    #[test]
    fn the_command_popup_names_its_title_and_keys() -> Result<(), TestError> {
        let rows = command_popup_rows("sipnab --filter 'msg_count > 5'", 80, 24)?;
        let text = rows.join("\n");
        assert!(text.contains(" Command line "), "the title:\n{text}");
        assert!(text.contains("Esc"), "the closing key:\n{text}");
        assert!(
            text.contains("sipnab --filter 'msg_count > 5'"),
            "the command:\n{text}"
        );
        Ok(())
    }

    /// A tiny terminal draws without a panic, and a short one keeps the
    /// popup inside the screen.
    #[test]
    fn the_command_popup_survives_tiny_terminals() -> Result<(), TestError> {
        let command = "sipnab --filter 'msg_count > 5'".repeat(20);
        for (w, h) in [(1u16, 1u16), (3, 3), (10, 4), (20, 6), (200, 3)] {
            let rows = command_popup_rows(&command, w, h)?;
            assert_eq!(rows.len(), usize::from(h), "{w}x{h} drew inside the screen");
        }
        Ok(())
    }

    // ── centered_popup geometry ────────────────────────────────────

    /// Oversized requests clamp to the area; smaller ones center inside it.
    #[test]
    fn centered_popup_clamps_to_area() -> Result<(), TestError> {
        let area = Rect::new(0, 0, 40, 20);
        let r = centered_popup(area, 100, 100);
        assert_eq!(r.width, 40);
        assert_eq!(r.height, 20);
        let r2 = centered_popup(area, 20, 10);
        assert_eq!(r2.width, 20);
        assert_eq!(r2.height, 10);
        assert_eq!(r2.x, 10);
        assert_eq!(r2.y, 5);
        Ok(())
    }

    // ── message diff edge cases ────────────────────────────────────
}
