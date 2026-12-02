// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Moving between a popup's options, and answering a two-answer confirmation.
//!
//! One rule for every popup: Tab and Down move to the next option, Shift-Tab
//! and Up to the previous one, and in a row of buttons Right and Left do too.
//! Enter takes the selected option and Esc cancels.
//!
//! The quit confirmation drew a `[ Yes ]   [ No ]` pair from v0.5.269 on,
//! with Yes in reverse video, but held no selection: the highlight was fixed
//! text and Tab and the arrows did nothing. The clear, unsaved-notes and
//! G.729 confirmations had the same missing selection. All four now keep it
//! here, and draw it from here.

use crate::tui::{App, KeyCode, KeyEvent, Popup};

/// One move through a popup's options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::tui) enum Step {
    /// To the next option: Tab, Down, and Right in a row of buttons.
    Next,
    /// To the previous option: Shift-Tab, Up, and Left in a row of buttons.
    Prev,
}

/// How a popup lays out its options, which decides whether Left and Right
/// move between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::tui) enum OptionAxis {
    /// Buttons side by side: Left and Right move between them as well.
    Row,
    /// A list, or a popup whose Left and Right move a text cursor: only Tab,
    /// Shift-Tab, Up and Down move between options.
    Column,
}

/// The move `code` makes through a popup's options, if any. Pure.
///
/// The one place that says which keys move between options, so no popup
/// can answer Tab and ignore the arrows, or the other way round.
pub(in crate::tui) fn option_step(code: KeyCode, axis: OptionAxis) -> Option<Step> {
    match code {
        KeyCode::Tab | KeyCode::Down => Some(Step::Next),
        KeyCode::BackTab | KeyCode::Up => Some(Step::Prev),
        KeyCode::Right if axis == OptionAxis::Row => Some(Step::Next),
        KeyCode::Left if axis == OptionAxis::Row => Some(Step::Prev),
        _ => None,
    }
}

/// One of a confirmation's two answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::tui) enum Answer {
    /// Go ahead: quit, discard, open the other capture, download.
    Yes,
    /// Do nothing: return to the session as it was.
    No,
}

impl Answer {
    /// The other answer. With two answers, every move goes there.
    #[must_use]
    pub(in crate::tui) fn other(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
        }
    }
}

/// The answer `popup` selects when it opens. Pure.
///
/// The clear confirmation preselects No, because its Yes discards packets a
/// live capture cannot read again. The G.729 offer preselects No (Not now),
/// as docs/g729.md's `[y/N]` documents: its Yes is an 18 MB download, which
/// a stray Enter must never start. The unsaved-notes prompt preselects No
/// (Keep this capture), because its Yes drops notes that exist nowhere
/// else. Only the quit confirmation preselects Yes: the operator asked to
/// quit, and Ctrl-C quits without asking anyway.
pub(in crate::tui) fn preselected(popup: &Popup) -> Answer {
    match popup {
        Popup::ClearConfirm(_) | Popup::G729Install | Popup::UnsavedNotes => Answer::No,
        _ => Answer::Yes,
    }
}

/// The answer selected in `popup` now.
///
/// A selection belongs to the popup it was made in, so one left over from
/// another question is never read as this one's.
pub(in crate::tui) fn selected_answer(app: &App, popup: &Popup) -> Answer {
    match &app.confirm_choice {
        Some((asked, answer)) if asked == popup => *answer,
        _ => preselected(popup),
    }
}

/// What a key does to an open two-answer confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::tui) enum ConfirmKey {
    /// Select this answer and keep asking.
    Select(Answer),
    /// Answer the question.
    Answer(Answer),
    /// Leave the question standing: a stray key neither answers nor
    /// dismisses it.
    Ignore,
}

/// What `code` does to a confirmation with `selected` selected. Pure.
///
/// `y` answers Yes; `n`, `q` and Esc answer No; Enter takes the selection;
/// a move selects the other answer.
pub(in crate::tui) fn confirm_key(selected: Answer, code: KeyCode) -> ConfirmKey {
    match code {
        KeyCode::Char('y' | 'Y') => ConfirmKey::Answer(Answer::Yes),
        KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => ConfirmKey::Answer(Answer::No),
        KeyCode::Enter => ConfirmKey::Answer(selected),
        _ => match option_step(code, OptionAxis::Row) {
            Some(_) => ConfirmKey::Select(selected.other()),
            None => ConfirmKey::Ignore,
        },
    }
}

/// Apply `key` to the open confirmation, and return its answer once it is
/// answered.
///
/// # Side effects
/// A move stores the new selection for this popup. An answer closes the
/// popup and forgets the selection, so the next question starts on its
/// preselected answer. Nothing else changes: acting on the answer is the
/// caller's.
pub(in crate::tui) fn answer_confirmation(app: &mut App, key: KeyEvent) -> Option<Answer> {
    let popup = app.active_popup.clone()?;
    match confirm_key(selected_answer(app, &popup), key.code) {
        ConfirmKey::Select(answer) => {
            app.confirm_choice = Some((popup, answer));
            None
        }
        ConfirmKey::Answer(answer) => {
            app.active_popup = None;
            app.confirm_choice = None;
            Some(answer)
        }
        ConfirmKey::Ignore => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::tui::controllers::handle_key_event;
    use crate::tui::render::test_support::{TestError, app_with_dialog};
    use crate::tui::{App, KeyCode, KeyEvent, KeyModifiers, Popup};

    /// Press `code` through the real key handler, as the terminal sends it:
    /// Shift-Tab arrives as `BackTab` with the Shift modifier.
    fn press(app: &mut App, code: KeyCode) {
        let modifiers = if code == KeyCode::BackTab {
            KeyModifiers::SHIFT
        } else {
            KeyModifiers::NONE
        };
        handle_key_event(app, KeyEvent::new(code, modifiers));
    }

    /// Every key that moves the selection between a confirmation's answers.
    const MOVES: [KeyCode; 6] = [
        KeyCode::Tab,
        KeyCode::BackTab,
        KeyCode::Right,
        KeyCode::Left,
        KeyCode::Down,
        KeyCode::Up,
    ];

    /// The status line the unsaved-notes question leaves when it is answered
    /// No.
    const NOTES_KEPT: &str = "Capture not changed; your notes are still here";

    /// The quit confirmation, opened by Esc as the operator opens it.
    fn open_quit() -> Result<App, TestError> {
        let mut app = App::with_processed_messages(Vec::new());
        press(&mut app, KeyCode::Esc);
        Ok(app)
    }

    /// The clear confirmation, opened by F5 during a live capture holding
    /// one dialog.
    fn open_clear() -> Result<App, TestError> {
        let mut app = app_with_dialog()?;
        app.set_capture_mode("Online (eth0)".to_string());
        press(&mut app, KeyCode::F(5));
        Ok(app)
    }

    /// The question before opening another capture over unsaved notes.
    fn open_unsaved_notes() -> Result<App, TestError> {
        let mut app = App::new_test();
        app.active_popup = Some(Popup::UnsavedNotes);
        Ok(app)
    }

    /// The offer to download the G.729 tables.
    fn open_g729() -> Result<App, TestError> {
        let mut app = App::new_test();
        app.active_popup = Some(Popup::G729Install);
        Ok(app)
    }

    fn quit_said_yes(app: &App) -> bool {
        app.should_quit
    }

    fn clear_said_yes(app: &App) -> bool {
        app.dialog_store.read().is_empty()
    }

    fn unsaved_notes_said_yes(app: &App) -> bool {
        app.status_error.as_deref() != Some(NOTES_KEPT)
    }

    fn g729_said_yes(app: &App) -> bool {
        app.g729_offer.pending_install
    }

    /// The same behaviors, generated for each two-answer confirmation, so
    /// the four cannot drift apart. Each case names how to open the
    /// question, how to tell that it was answered Yes, and which answer is
    /// preselected.
    macro_rules! confirmation_navigation_tests {
        ($case:ident, $open:path, $said_yes:path, $default_yes:expr) => {
            mod $case {
                use super::*;

                const DEFAULT_YES: bool = $default_yes;

                fn open() -> Result<App, TestError> {
                    let app = $open()?;
                    assert!(
                        app.active_popup.is_some(),
                        "the confirmation must be open before the test drives it"
                    );
                    Ok(app)
                }

                /// Success: Enter with nothing moved takes the preselected
                /// answer.
                #[test]
                fn enter_takes_the_preselected_answer() -> Result<(), TestError> {
                    let mut app = open()?;
                    press(&mut app, KeyCode::Enter);
                    assert_eq!(app.active_popup, None, "Enter answers and closes");
                    assert_eq!(
                        $said_yes(&app),
                        DEFAULT_YES,
                        "Enter takes the preselected answer"
                    );
                    Ok(())
                }

                /// Success: Tab moves to the other answer, and Enter takes it.
                #[test]
                fn tab_then_enter_takes_the_other_answer() -> Result<(), TestError> {
                    let mut app = open()?;
                    press(&mut app, KeyCode::Tab);
                    press(&mut app, KeyCode::Enter);
                    assert_eq!(app.active_popup, None, "Enter answers and closes");
                    assert_eq!(
                        $said_yes(&app),
                        !DEFAULT_YES,
                        "Tab moved the selection to the other answer"
                    );
                    Ok(())
                }

                /// Success: Shift-Tab moves to the other answer.
                #[test]
                fn shift_tab_then_enter_takes_the_other_answer() -> Result<(), TestError> {
                    let mut app = open()?;
                    press(&mut app, KeyCode::BackTab);
                    press(&mut app, KeyCode::Enter);
                    assert_eq!(
                        $said_yes(&app),
                        !DEFAULT_YES,
                        "Shift-Tab moved the selection to the other answer"
                    );
                    Ok(())
                }

                /// Success: Right moves to the other answer.
                #[test]
                fn right_then_enter_takes_the_other_answer() -> Result<(), TestError> {
                    let mut app = open()?;
                    press(&mut app, KeyCode::Right);
                    press(&mut app, KeyCode::Enter);
                    assert_eq!(
                        $said_yes(&app),
                        !DEFAULT_YES,
                        "Right moved the selection to the other answer"
                    );
                    Ok(())
                }

                /// Success: Left moves to the other answer.
                #[test]
                fn left_then_enter_takes_the_other_answer() -> Result<(), TestError> {
                    let mut app = open()?;
                    press(&mut app, KeyCode::Left);
                    press(&mut app, KeyCode::Enter);
                    assert_eq!(
                        $said_yes(&app),
                        !DEFAULT_YES,
                        "Left moved the selection to the other answer"
                    );
                    Ok(())
                }

                /// Success: Down moves to the other answer.
                #[test]
                fn down_then_enter_takes_the_other_answer() -> Result<(), TestError> {
                    let mut app = open()?;
                    press(&mut app, KeyCode::Down);
                    press(&mut app, KeyCode::Enter);
                    assert_eq!(
                        $said_yes(&app),
                        !DEFAULT_YES,
                        "Down moved the selection to the other answer"
                    );
                    Ok(())
                }

                /// Success: Up moves to the other answer.
                #[test]
                fn up_then_enter_takes_the_other_answer() -> Result<(), TestError> {
                    let mut app = open()?;
                    press(&mut app, KeyCode::Up);
                    press(&mut app, KeyCode::Enter);
                    assert_eq!(
                        $said_yes(&app),
                        !DEFAULT_YES,
                        "Up moved the selection to the other answer"
                    );
                    Ok(())
                }

                /// Edge: with two answers every move key wraps, so two
                /// presses of the same key come back to the preselected one.
                #[test]
                fn two_moves_wrap_back_to_the_preselected_answer() -> Result<(), TestError> {
                    for code in MOVES {
                        let mut app = open()?;
                        press(&mut app, code);
                        press(&mut app, code);
                        press(&mut app, KeyCode::Enter);
                        assert_eq!(
                            $said_yes(&app),
                            DEFAULT_YES,
                            "{code:?} twice wraps back to the preselected answer"
                        );
                    }
                    Ok(())
                }

                /// Edge: Tab then Shift-Tab returns to where it started.
                #[test]
                fn tab_then_shift_tab_returns() -> Result<(), TestError> {
                    let mut app = open()?;
                    press(&mut app, KeyCode::Tab);
                    press(&mut app, KeyCode::BackTab);
                    press(&mut app, KeyCode::Enter);
                    assert_eq!($said_yes(&app), DEFAULT_YES, "Shift-Tab undoes Tab");
                    Ok(())
                }

                /// Failure: a move answers nothing and leaves the question
                /// on screen.
                #[test]
                fn a_move_answers_nothing() -> Result<(), TestError> {
                    for code in MOVES {
                        let mut app = open()?;
                        let asked = app.active_popup.clone();
                        press(&mut app, code);
                        assert_eq!(app.active_popup, asked, "{code:?} leaves the question open");
                        assert!(!app.should_quit, "{code:?} must not quit");
                    }
                    Ok(())
                }

                /// Failure: `y` still answers Yes with No selected.
                #[test]
                fn y_answers_yes_whatever_is_selected() -> Result<(), TestError> {
                    for moves in 0..2 {
                        let mut app = open()?;
                        for _ in 0..moves {
                            press(&mut app, KeyCode::Tab);
                        }
                        press(&mut app, KeyCode::Char('y'));
                        assert_eq!(app.active_popup, None, "y answers and closes");
                        assert!($said_yes(&app), "y is Yes after {moves} moves");
                    }
                    Ok(())
                }

                /// Failure: `n` still answers No with Yes selected.
                #[test]
                fn n_answers_no_whatever_is_selected() -> Result<(), TestError> {
                    for moves in 0..2 {
                        let mut app = open()?;
                        for _ in 0..moves {
                            press(&mut app, KeyCode::Tab);
                        }
                        press(&mut app, KeyCode::Char('n'));
                        assert_eq!(app.active_popup, None, "n answers and closes");
                        assert!(!$said_yes(&app), "n is No after {moves} moves");
                    }
                    Ok(())
                }

                /// Failure: Esc cancels whatever is selected.
                #[test]
                fn esc_cancels_whatever_is_selected() -> Result<(), TestError> {
                    for moves in 0..2 {
                        let mut app = open()?;
                        for _ in 0..moves {
                            press(&mut app, KeyCode::Right);
                        }
                        press(&mut app, KeyCode::Esc);
                        assert_eq!(app.active_popup, None, "Esc closes");
                        assert!(!$said_yes(&app), "Esc is No after {moves} moves");
                    }
                    Ok(())
                }

                /// Edge: a selection does not outlive its question. Moved,
                /// canceled and asked again, the question starts on its
                /// preselected answer.
                #[test]
                fn a_new_question_starts_on_the_preselected_answer() -> Result<(), TestError> {
                    let mut app = open()?;
                    let asked = app.active_popup.clone();
                    press(&mut app, KeyCode::Tab);
                    press(&mut app, KeyCode::Esc);
                    assert_eq!(app.active_popup, None, "Esc closed the first question");
                    // The first answer's status line is not part of the
                    // second question; the unsaved-notes case reads it.
                    app.status_error = None;
                    let mut again = open()?;
                    // The same App, asked again: carry the first app's state
                    // over except the popup the second open set.
                    std::mem::swap(&mut app.active_popup, &mut again.active_popup);
                    assert_eq!(app.active_popup, asked, "asked again");
                    press(&mut app, KeyCode::Enter);
                    assert_eq!(
                        $said_yes(&app),
                        DEFAULT_YES,
                        "the second question starts on the preselected answer"
                    );
                    Ok(())
                }
            }
        };
    }

    confirmation_navigation_tests!(quit, open_quit, quit_said_yes, true);
    confirmation_navigation_tests!(clear, open_clear, clear_said_yes, false);
    // Keep this capture is preselected: Open anyway drops the notes, and an
    // answer that loses data must never follow from a stray Enter.
    confirmation_navigation_tests!(
        unsaved_notes,
        open_unsaved_notes,
        unsaved_notes_said_yes,
        false
    );

    /// Failure: Enter on a fresh unsaved-notes prompt keeps the capture and
    /// its notes. Enter opened the other capture, which drops the notes.
    #[test]
    fn enter_on_a_fresh_unsaved_notes_prompt_keeps_the_capture() {
        let mut app = App::new_test();
        app.pending_swap = Some(crate::tui::PendingSwap {
            path: "/nonexistent.invalid/other.pcap".to_string(),
            filter: None,
        });
        app.active_popup = Some(Popup::UnsavedNotes);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.active_popup, None, "Enter answers the prompt");
        assert!(
            app.pcap_load.is_none(),
            "Enter on a fresh prompt must not start loading the other capture"
        );
        assert!(app.pending_swap.is_none(), "the swap is dropped, not run");
        assert_eq!(
            app.status_error.as_deref(),
            Some(NOTES_KEPT),
            "it says the capture and the notes are kept"
        );
    }
    // Not now is preselected: docs/g729.md documents `[y/N]`, and an 18 MB
    // download must never follow from a stray Enter.
    confirmation_navigation_tests!(g729, open_g729, g729_said_yes, false);

    /// Failure: Enter on a fresh G.729 offer does not download. The
    /// documented default is No (`[y/N]`); Enter downloaded.
    #[test]
    fn enter_on_a_fresh_g729_offer_does_not_download() {
        let mut app = App::new_test();
        app.active_popup = Some(Popup::G729Install);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.active_popup, None, "Enter answers the offer");
        assert!(
            !app.g729_offer.pending_install,
            "Enter on a fresh offer must not queue the download"
        );
        assert_eq!(
            app.status_error.as_deref(),
            Some(crate::rtp::g729_tables::NOT_INSTALLED),
            "it says how to install later instead"
        );
    }

    /// The settings popup, open on its first row.
    fn open_settings() -> App {
        let mut app = App::new_test();
        app.active_popup = Some(Popup::SettingsDialog);
        app.settings_dialog.focused_item = 0;
        app
    }

    /// Success: Tab moves the settings popup to its next row.
    #[test]
    fn settings_tab_moves_to_the_next_row() {
        let mut app = open_settings();
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.settings_dialog.focused_item, 1, "Tab moves down a row");
        assert_eq!(
            app.active_popup,
            Some(Popup::SettingsDialog),
            "and leaves the popup open"
        );
    }

    /// Success: Shift-Tab moves the settings popup to its previous row.
    #[test]
    fn settings_shift_tab_moves_to_the_previous_row() {
        let mut app = open_settings();
        app.settings_dialog.focused_item = 2;
        press(&mut app, KeyCode::BackTab);
        assert_eq!(
            app.settings_dialog.focused_item, 1,
            "Shift-Tab moves up a row"
        );
    }

    /// Edge: Tab stops at the last settings row, as Down does.
    #[test]
    fn settings_tab_stops_at_the_last_row() {
        let mut app = open_settings();
        let last = crate::tui::SETTINGS_ITEM_COUNT - 1;
        app.settings_dialog.focused_item = last;
        press(&mut app, KeyCode::Tab);
        assert_eq!(
            app.settings_dialog.focused_item, last,
            "Tab clamps at the end"
        );
        press(&mut app, KeyCode::Down);
        assert_eq!(app.settings_dialog.focused_item, last, "Down clamps too");
    }

    /// Edge: Shift-Tab stops at the first settings row, as Up does.
    #[test]
    fn settings_shift_tab_stops_at_the_first_row() {
        let mut app = open_settings();
        press(&mut app, KeyCode::BackTab);
        assert_eq!(app.settings_dialog.focused_item, 0, "Shift-Tab clamps");
        press(&mut app, KeyCode::Up);
        assert_eq!(app.settings_dialog.focused_item, 0, "Up clamps too");
    }

    /// Failure: Left and Right do not move between settings rows; a row is
    /// a list entry, not a button in a row.
    #[test]
    fn settings_left_and_right_do_not_move() {
        let mut app = open_settings();
        app.settings_dialog.focused_item = 1;
        press(&mut app, KeyCode::Left);
        press(&mut app, KeyCode::Right);
        assert_eq!(app.settings_dialog.focused_item, 1, "no move");
    }

    /// The call list with its column selector open on the first column.
    fn open_column_selector() -> App {
        let mut app = App::new_test();
        app.call_list.column_selector_open = true;
        app.call_list.column_selector_cursor = 0;
        app
    }

    /// Success: Tab moves the column selector to the next column.
    #[test]
    fn column_selector_tab_moves_to_the_next_column() {
        let mut app = open_column_selector();
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.call_list.column_selector_cursor, 1, "Tab moves down");
        assert!(app.call_list.column_selector_open, "and leaves it open");
    }

    /// Success: Shift-Tab moves the column selector to the previous column.
    #[test]
    fn column_selector_shift_tab_moves_to_the_previous_column() {
        let mut app = open_column_selector();
        app.call_list.column_selector_cursor = 3;
        press(&mut app, KeyCode::BackTab);
        assert_eq!(
            app.call_list.column_selector_cursor, 2,
            "Shift-Tab moves up"
        );
        assert!(app.call_list.column_selector_open, "and leaves it open");
    }

    /// Edge: Shift-Tab stops at the first column, as Up does.
    #[test]
    fn column_selector_shift_tab_stops_at_the_first_column() {
        let mut app = open_column_selector();
        press(&mut app, KeyCode::BackTab);
        assert_eq!(app.call_list.column_selector_cursor, 0, "clamps");
        assert_eq!(
            app.current_view,
            crate::tui::View::CallList,
            "Shift-Tab did not fall through to the call list"
        );
    }

    /// Failure: Tab in the column selector does not reach the call list,
    /// where it switches to the RTP streams view.
    #[test]
    fn column_selector_tab_does_not_switch_views() {
        let mut app = open_column_selector();
        press(&mut app, KeyCode::Tab);
        assert_eq!(
            app.current_view,
            crate::tui::View::CallList,
            "Tab stayed in the selector"
        );
    }

    /// The Name Address popup offering two endpoints, the first active.
    fn open_name_dialog() -> App {
        let mut app = App::new_test();
        app.name_dialog.targets = vec![
            crate::tui::NameTarget {
                ip: "192.0.2.10".to_string(),
                name: String::new(),
            },
            crate::tui::NameTarget {
                ip: "192.0.2.20".to_string(),
                name: String::new(),
            },
        ];
        app.name_dialog.active = 0;
        app.active_popup = Some(Popup::NameAddress);
        app
    }

    /// Success: Down moves the Name Address popup to the next endpoint.
    #[test]
    fn name_dialog_down_moves_to_the_next_endpoint() {
        let mut app = open_name_dialog();
        press(&mut app, KeyCode::Down);
        assert_eq!(app.name_dialog.active, 1, "Down moves to the next endpoint");
        assert_eq!(app.active_popup, Some(Popup::NameAddress), "still open");
    }

    /// Success: Up moves the Name Address popup to the previous endpoint.
    #[test]
    fn name_dialog_up_moves_to_the_previous_endpoint() {
        let mut app = open_name_dialog();
        app.name_dialog.active = 1;
        press(&mut app, KeyCode::Up);
        assert_eq!(app.name_dialog.active, 0, "Up moves back");
    }

    /// Edge: Up and Down wrap around the endpoints, as Tab and Shift-Tab do.
    #[test]
    fn name_dialog_up_and_down_wrap_as_tab_does() {
        let mut app = open_name_dialog();
        press(&mut app, KeyCode::Up);
        assert_eq!(
            app.name_dialog.active, 1,
            "Up from the first wraps to the last"
        );
        press(&mut app, KeyCode::Down);
        assert_eq!(
            app.name_dialog.active, 0,
            "Down from the last wraps to the first"
        );
    }

    /// Failure: Left and Right still move the text cursor in the Name
    /// Address popup, not between endpoints.
    #[test]
    fn name_dialog_left_and_right_stay_in_the_name() {
        let mut app = open_name_dialog();
        press(&mut app, KeyCode::Char('a'));
        press(&mut app, KeyCode::Char('b'));
        press(&mut app, KeyCode::Left);
        assert_eq!(app.name_dialog.active, 0, "Left does not change endpoint");
        assert_eq!(app.name_dialog.cursor, 1, "Left moved the text cursor");
        press(&mut app, KeyCode::Right);
        assert_eq!(app.name_dialog.active, 0, "Right does not change endpoint");
        assert_eq!(app.name_dialog.cursor, 2, "Right moved the text cursor");
    }

    use super::{
        Answer, ConfirmKey, OptionAxis, Step, confirm_key, option_step, preselected,
        selected_answer,
    };

    /// Success: Tab and Down step forward, Shift-Tab and Up back, on both
    /// axes.
    #[test]
    fn tab_down_and_their_reverses_step_on_both_axes() {
        for axis in [OptionAxis::Row, OptionAxis::Column] {
            assert_eq!(
                option_step(KeyCode::Tab, axis),
                Some(Step::Next),
                "{axis:?}"
            );
            assert_eq!(
                option_step(KeyCode::Down, axis),
                Some(Step::Next),
                "{axis:?}"
            );
            assert_eq!(
                option_step(KeyCode::BackTab, axis),
                Some(Step::Prev),
                "{axis:?}"
            );
            assert_eq!(option_step(KeyCode::Up, axis), Some(Step::Prev), "{axis:?}");
        }
    }

    /// Success: in a row of buttons Right steps forward and Left back.
    #[test]
    fn right_and_left_step_in_a_row() {
        assert_eq!(
            option_step(KeyCode::Right, OptionAxis::Row),
            Some(Step::Next),
            "Right"
        );
        assert_eq!(
            option_step(KeyCode::Left, OptionAxis::Row),
            Some(Step::Prev),
            "Left"
        );
    }

    /// Failure: in a column Left and Right are left to the text cursor.
    #[test]
    fn right_and_left_do_not_step_in_a_column() {
        assert_eq!(
            option_step(KeyCode::Right, OptionAxis::Column),
            None,
            "Right"
        );
        assert_eq!(option_step(KeyCode::Left, OptionAxis::Column), None, "Left");
    }

    /// Failure: Enter, Esc, Space and letters are not moves.
    #[test]
    fn other_keys_do_not_step() {
        for code in [
            KeyCode::Enter,
            KeyCode::Esc,
            KeyCode::Char(' '),
            KeyCode::Char('j'),
            KeyCode::Home,
            KeyCode::PageDown,
        ] {
            assert_eq!(option_step(code, OptionAxis::Row), None, "{code:?}");
        }
    }

    /// Success: Enter takes whichever answer is selected.
    #[test]
    fn enter_takes_the_selection() {
        for selected in [Answer::Yes, Answer::No] {
            assert_eq!(
                confirm_key(selected, KeyCode::Enter),
                ConfirmKey::Answer(selected),
                "Enter with {selected:?} selected"
            );
        }
    }

    /// Success: every move selects the other answer.
    #[test]
    fn every_move_selects_the_other_answer() {
        for code in MOVES {
            assert_eq!(
                confirm_key(Answer::Yes, code),
                ConfirmKey::Select(Answer::No),
                "{code:?} from Yes"
            );
            assert_eq!(
                confirm_key(Answer::No, code),
                ConfirmKey::Select(Answer::Yes),
                "{code:?} from No"
            );
        }
    }

    /// Failure: the letter and Esc answers ignore the selection.
    #[test]
    fn letters_and_esc_ignore_the_selection() {
        for selected in [Answer::Yes, Answer::No] {
            for code in [KeyCode::Char('y'), KeyCode::Char('Y')] {
                assert_eq!(
                    confirm_key(selected, code),
                    ConfirmKey::Answer(Answer::Yes),
                    "{code:?} with {selected:?}"
                );
            }
            for code in [
                KeyCode::Char('n'),
                KeyCode::Char('N'),
                KeyCode::Char('q'),
                KeyCode::Esc,
            ] {
                assert_eq!(
                    confirm_key(selected, code),
                    ConfirmKey::Answer(Answer::No),
                    "{code:?} with {selected:?}"
                );
            }
        }
    }

    /// Failure: a stray key neither answers nor moves.
    #[test]
    fn a_stray_key_is_ignored() {
        for code in [
            KeyCode::Char('x'),
            KeyCode::Char(' '),
            KeyCode::Home,
            KeyCode::End,
            KeyCode::PageUp,
            KeyCode::F(1),
        ] {
            assert_eq!(
                confirm_key(Answer::Yes, code),
                ConfirmKey::Ignore,
                "{code:?}"
            );
        }
    }

    /// Edge: only the quit confirmation preselects Yes. The clear, G.729 and
    /// unsaved-notes answers that lose data or act outward are never the
    /// default.
    #[test]
    fn only_the_quit_confirmation_preselects_yes() {
        for kind in [
            crate::tui::ClearKind::Calls,
            crate::tui::ClearKind::Matching,
            crate::tui::ClearKind::NonMatching,
        ] {
            assert_eq!(
                preselected(&Popup::ClearConfirm(kind)),
                Answer::No,
                "{kind:?}"
            );
        }
        assert_eq!(preselected(&Popup::G729Install), Answer::No, "G.729 offer");
        assert_eq!(
            preselected(&Popup::UnsavedNotes),
            Answer::No,
            "unsaved-notes prompt"
        );
        assert_eq!(preselected(&Popup::QuitConfirm), Answer::Yes, "quit");
    }

    /// Edge: a selection made in one popup is not read as another's.
    #[test]
    fn a_selection_belongs_to_its_popup() {
        let mut app = App::new_test();
        app.confirm_choice = Some((Popup::UnsavedNotes, Answer::Yes));
        assert_eq!(
            selected_answer(&app, &Popup::UnsavedNotes),
            Answer::Yes,
            "the unsaved-notes popup's own selection"
        );
        assert_eq!(
            selected_answer(&app, &Popup::G729Install),
            Answer::No,
            "another popup starts on its preselected answer"
        );
        app.confirm_choice = Some((
            Popup::ClearConfirm(crate::tui::ClearKind::Calls),
            Answer::Yes,
        ));
        assert_eq!(
            selected_answer(&app, &Popup::ClearConfirm(crate::tui::ClearKind::Matching)),
            Answer::No,
            "a clear of another kind is another question"
        );
    }

    /// Edge: the other answer of the other answer is the first.
    #[test]
    fn other_is_its_own_inverse() {
        for answer in [Answer::Yes, Answer::No] {
            assert_ne!(answer.other(), answer, "{answer:?} has another answer");
            assert_eq!(answer.other().other(), answer, "{answer:?} round trip");
        }
    }

    /// Edge: the quit question asked again by Esc, after a move and a
    /// cancel, starts on Yes. The same App throughout, through the real
    /// handler.
    #[test]
    fn the_quit_question_asked_twice_starts_on_yes() {
        let mut app = App::with_processed_messages(Vec::new());
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.active_popup, None, "canceled");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.active_popup, Some(Popup::QuitConfirm), "asked again");
        press(&mut app, KeyCode::Enter);
        assert!(app.should_quit, "Enter takes Yes, the preselected answer");
    }
}
