// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! TUI snapshot tests using ratatui's TestBackend and insta.
//!
//! Each test renders a specific view into an in-memory terminal buffer, then
//! snapshots the textual content via `insta::assert_snapshot!`.
//!
//! Determinism: fixtures use a fixed base timestamp, fixed addresses, and a
//! pinned test version string, so a buffer renders identically on every run;
//! save/file dialogs override their time-derived default paths. Snapshots
//! live in `tests/snapshots/` — review intended visual changes with
//! `cargo insta review`. The whole module is gated on the `tui` feature, and
//! one view (`stream_detail_view`) snapshots under per-feature names because
//! the `audio` build renders an extra footer hint.

// Low-level SIP fixture builders shared with `tui_state_test.rs` so the two
// suites can't drift. Declared at file scope (not nested) so the `#[path]`
// resolves against `tests/`.

#[cfg(feature = "tui")]
#[path = "support/tui_fixtures.rs"]
mod fixtures;

#[cfg(feature = "tui")]
mod tui_snapshots {
    use super::fixtures::TestError;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use chrono::{DateTime, TimeDelta, Utc};
    use parking_lot::RwLock;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use crossterm::event::KeyCode;
    use sipnab::capture::parse::TransportProto;
    use sipnab::rtp::parser::RtpHeader;
    use sipnab::rtp::stream_store::StreamStore;
    use sipnab::sip::SipMessage;
    use sipnab::sip::dialog_store::DialogStore;
    use sipnab::sip::parser::parse_sip;
    use sipnab::tui::App;

    // ── Helper: extract buffer as a plain string ───────────────────────

    /// Flatten the terminal buffer into one string, one line per row, with
    /// trailing spaces trimmed so snapshots stay stable across widths.
    ///
    /// # Arguments
    /// * `terminal` - The in-memory terminal whose buffer is read.
    ///
    /// # Returns
    /// The newline-joined visible text of the buffer.
    fn buffer_to_string(terminal: &Terminal<TestBackend>) -> Result<String, TestError> {
        let buf = terminal.backend().buffer();
        let area = buf.area;
        let mut output = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                let cell = buf.cell((x, y)).ok_or("cell outside the buffer")?;
                output.push_str(cell.symbol());
            }
            // Trim trailing spaces for stable snapshots
            let trimmed = output.trim_end_matches(' ');
            output.truncate(trimmed.len());
            output.push('\n');
        }
        Ok(output)
    }

    // ── Helper: SIP message constructors ───────────────────────────────
    //
    // The low-level fixture builders (endpoint addresses, base timestamp,
    // raw-wire assembly, minimal INVITE/response) are shared with
    // `tui_state_test.rs` via the file-scoped `fixtures` module above so the
    // two suites can't drift. Snapshot-specific builders (BYE, SDP variants,
    // dialog assemblers) stay below.
    use super::fixtures::{base_ts, build_sip, endpoint_a, endpoint_b, make_invite, make_response};

    /// Parse a BYE (A-side to B-side, CSeq 2) that completes a dialog.
    ///
    /// # Returns
    /// The parsed `SipMessage`, or an error if parsing fails.
    fn make_bye(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "BYE sip:1002@example.com SIP/2.0",
            &[
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: \"Bob\" <sip:1002@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                "CSeq: 2 BYE",
                "Content-Length: 0",
            ],
        );
        Ok(parse_sip(
            &raw,
            ts,
            endpoint_a(),
            endpoint_b(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    // ── Helper: create App with 3 test dialogs ─────────────────────────

    /// Build an `App` preloaded with three fixture dialogs:
    ///
    /// Dialog 1: Completed INVITE 1001 -> 1002
    /// Dialog 2: Failed INVITE 1003 -> 1004
    /// Dialog 3: Active (InCall) INVITE 1005 -> 1006
    ///
    /// # Returns
    /// The `App` with all eight messages (including 180 and BYE for dialog 1)
    /// already processed into its dialog store.
    fn test_app_with_dialogs() -> Result<App, TestError> {
        let t0 = base_ts()?;
        let messages = vec![
            // Dialog 1: Completed
            make_invite("call-1@test", "1001", "1002", t0)?,
            make_response(
                "call-1@test",
                180,
                "Ringing",
                "INVITE",
                t0 + TimeDelta::seconds(1),
            )?,
            make_response(
                "call-1@test",
                200,
                "OK",
                "INVITE",
                t0 + TimeDelta::seconds(2),
            )?,
            make_bye("call-1@test", t0 + TimeDelta::seconds(62))?,
            // Dialog 2: Failed
            make_invite("call-2@test", "1003", "1004", t0 + TimeDelta::seconds(5))?,
            make_response(
                "call-2@test",
                503,
                "Service Unavailable",
                "INVITE",
                t0 + TimeDelta::seconds(6),
            )?,
            // Dialog 3: Active (InCall)
            make_invite("call-3@test", "1005", "1006", t0 + TimeDelta::seconds(10))?,
            make_response(
                "call-3@test",
                200,
                "OK",
                "INVITE",
                t0 + TimeDelta::seconds(12),
            )?,
        ];
        Ok(App::with_processed_messages(messages))
    }

    /// Create an App with streams for stream list tests.
    ///
    /// Stream 1 (SSRC `0xAAAABBBB`, PCMU) is linked to dialog `call-1@test`;
    /// stream 2 (SSRC `0xCCCCDDDD`, PCMA) is marked orphaned.
    ///
    /// # Returns
    /// An `App` built over the populated dialog and stream stores.
    fn test_app_with_streams() -> Result<App, TestError> {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));

        // Add two RTP streams via the store
        {
            let mut store = ss.write();
            let ts = DateTime::from_timestamp(1_700_000_000, 0).ok_or("timestamp out of range")?;

            // Stream 1: healthy, linked to dialog
            let parsed1 = sipnab::capture::ParsedPacket {
                frame_bytes: None,
                frame: None,
                timestamp: ts,
                src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                src_port: 20000,
                dst_port: 30000,
                transport: sipnab::capture::parse::TransportProto::Udp,
                payload: vec![0u8; 172].into(),
                ip_id: None,
                tcp_seq: None,
                tcp_flags: None,
                fragment_offset: None,
                more_fragments: false,
                ip_protocol: 17,
                // Marked EF, the conventional voice codepoint, so the
                // snapshot proves the detail view RENDERS a marking and names
                // it. A fixture left unmarked would pin the "not observed"
                // branch and let the naming break silently.
                dscp: Some(46),
                input_origin: sipnab::capture::parse::InputOrigin::Wire,
                hep: None,
            };
            let rtp1 = RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                csrc_count: 0,
                marker: false,
                payload_type: 0,
                sequence: 1,
                timestamp: 0,
                ssrc: 0xAAAA_BBBB,
                payload_offset: 12,
            };
            store.process_rtp(&parsed1, &rtp1, ts);
            store.link_to_dialog(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000, "call-1@test");

            // Stream 2: orphaned
            let parsed2 = sipnab::capture::ParsedPacket {
                frame_bytes: None,
                frame: None,
                timestamp: ts,
                src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
                dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
                src_port: 20002,
                dst_port: 30002,
                transport: sipnab::capture::parse::TransportProto::Udp,
                payload: vec![0u8; 172].into(),
                ip_id: None,
                tcp_seq: None,
                tcp_flags: None,
                fragment_offset: None,
                more_fragments: false,
                ip_protocol: 17,
                dscp: None,
                input_origin: sipnab::capture::parse::InputOrigin::Wire,
                hep: None,
            };
            let rtp2 = RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                csrc_count: 0,
                marker: false,
                payload_type: 8,
                sequence: 100,
                timestamp: 0,
                ssrc: 0xCCCC_DDDD,
                payload_offset: 12,
            };
            // No SDP ever names this stream, so no dialog claims it — which is
            // the whole of what makes it an orphan, from its first packet.
            store.process_rtp(&parsed2, &rtp2, ts);
        }

        Ok(App::new(
            ds,
            ss,
            sipnab::tui::Theme::default(),
            sipnab::tui::Keymap::default(),
        ))
    }

    /// Feed one RTP packet (`ssrc`, `seq`) A→B into `store` at `ts`.
    ///
    /// Sequence gaps between successive calls register as packet loss, which
    /// the packet-loss-map fixtures rely on to place clustered vs no loss.
    fn push_rtp(store: &mut StreamStore, ssrc: u32, seq: u16, ts: DateTime<Utc>) {
        let parsed = sipnab::capture::ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: ts,
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 20000,
            dst_port: 30000,
            transport: TransportProto::Udp,
            payload: vec![0u8; 172].into(),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            // Marked EF, the conventional voice codepoint, so the snapshot
            // proves the detail view RENDERS a marking and names it — a
            // fixture left unmarked would pin the "not observed" branch and
            // let the naming break silently.
            dscp: Some(46),
            input_origin: sipnab::capture::parse::InputOrigin::Wire,
            hep: None,
        };
        let rtp = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: seq,
            timestamp: u32::from(seq) * 160,
            ssrc,
            payload_offset: 12,
        };
        store.process_rtp(&parsed, &rtp, ts);
    }

    /// An App with a single PCMU stream whose loss is one contiguous burst
    /// (a 100-packet sequence gap) surrounded by clean traffic — the
    /// clustered signature the loss map draws as a dark run.
    fn test_app_with_clustered_loss() -> Result<App, TestError> {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let ssrc = 0xAAAA_BBBB;
        {
            let mut store = ss.write();
            let t0 = DateTime::from_timestamp(1_700_000_000, 0).ok_or("timestamp out of range")?;
            // Arrival time follows the SEQUENCE NUMBER, not the count of
            // packets pushed. The hundred lost packets still occupied their
            // 20 ms slots on the wire, so a clock advanced per received packet
            // would compress the whole burst into no time at all — and the
            // stream would then describe 141 frames spread over 800 ms, a
            // 5.7 ms cadence no codec emits. `burst_gap_analysis` measures
            // that cadence, so an inconsistent fixture reports a two-second
            // outage as one.
            let at = |seq: u16| t0 + TimeDelta::milliseconds(i64::from(seq - 1000) * 20);
            // Clean lead-in.
            for seq in 1000..1020u16 {
                push_rtp(&mut store, ssrc, seq, at(seq));
            }
            // One big gap: sequences 1020..1119 are lost (a burst).
            push_rtp(&mut store, ssrc, 1120, at(1120));
            // Clean tail.
            for seq in 1121..1141u16 {
                push_rtp(&mut store, ssrc, seq, at(seq));
            }
        }
        Ok(App::new(
            ds,
            ss,
            sipnab::tui::Theme::default(),
            sipnab::tui::Keymap::default(),
        ))
    }

    /// An App with a single loss-free PCMU stream — the loss map's
    /// degraded, empty-window path.
    fn test_app_with_clean_stream() -> Result<App, TestError> {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let ssrc = 0xAAAA_BBBB;
        {
            let mut store = ss.write();
            let t0 = DateTime::from_timestamp(1_700_000_000, 0).ok_or("timestamp out of range")?;
            for (i, seq) in (1..40u16).enumerate() {
                push_rtp(
                    &mut store,
                    ssrc,
                    seq,
                    t0 + TimeDelta::milliseconds(i as i64 * 20),
                );
            }
        }
        Ok(App::new(
            ds,
            ss,
            sipnab::tui::Theme::default(),
            sipnab::tui::Keymap::default(),
        ))
    }

    /// Navigate an app holding one stream to that stream's packet loss map:
    /// Call List → RTP Streams (Tab) → Stream Detail (Enter) → Loss Map (L).
    fn open_loss_map(app: &mut App) {
        app.handle_key(KeyCode::Tab); // CallList -> StreamList
        app.handle_key(KeyCode::Enter); // -> StreamDetail of the one stream
        app.handle_key(KeyCode::Char('L')); // -> StreamLossMap
    }

    // ── Snapshot tests ────────────────────────────────────────────────

    /// Snapshot: the packet loss map of a stream whose loss is one contiguous
    /// burst — the strip must show a dark run of density glyphs.
    #[test]
    fn loss_map_clustered() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 18);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_clustered_loss()?;
        open_loss_map(&mut app);
        assert!(
            matches!(app.current_view(), sipnab::tui::View::StreamLossMap(_)),
            "expected the loss-map view, got {:?}",
            app.current_view()
        );

        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        assert!(
            output.contains('\u{2588}') || output.contains('\u{2593}'),
            "clustered loss must draw a heavy density glyph:\n{output}"
        );
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the packet loss map of a loss-free stream — the centered
    /// empty-window message replaces the density strip.
    #[test]
    fn loss_map_no_loss() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 18);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_clean_stream()?;
        open_loss_map(&mut app);

        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        assert!(
            output.contains("No packet loss recorded in the retained window"),
            "empty-window message missing:\n{output}"
        );
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: empty call list at 80x24.
    #[test]
    fn call_list_empty() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::new_test();

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: call list with the three fixture dialogs at 80x24.
    #[test]
    fn call_list_with_dialogs() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the same call list at 130x40, where the wide layout fits more columns.
    #[test]
    fn call_list_with_dialogs_wide() -> Result<(), TestError> {
        let backend = TestBackend::new(130, 40);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Hide the given call-list columns through the real F10 selector, the
    /// way a user would.
    ///
    /// # Arguments
    /// * `app` - Application whose column layout is changed.
    /// * `columns` - Column indices in `COLUMN_LABELS` order, ASCENDING; the
    ///   cursor only walks forward, so an out-of-order list would silently
    ///   toggle the wrong columns.
    ///
    /// # Side effects
    /// Opens the selector, toggles each named column off, and closes it, so
    /// the caller's next draw reflects the new layout.
    fn hide_columns(app: &mut sipnab::tui::App, columns: &[usize]) {
        app.handle_key(KeyCode::F(10));
        let mut cursor = 0usize;
        for &c in columns {
            assert!(c >= cursor, "hide_columns needs ascending indices, got {c}");
            for _ in cursor..c {
                app.handle_key(KeyCode::Down);
            }
            cursor = c;
            app.handle_key(KeyCode::Char(' '));
        }
        app.handle_key(KeyCode::Enter);
    }

    /// Render the fixture call list at one width, optionally hiding columns.
    ///
    /// # Arguments
    /// * `width` - Terminal width in cells; height is fixed at 12, enough for
    ///   the three status lines, the header, the three fixture rows and the
    ///   f-key bar.
    /// * `hide` - Column indices to switch off via the F10 selector.
    ///
    /// # Returns
    /// The flattened buffer text.
    fn render_call_list_at(width: u16, hide: &[usize]) -> Result<String, TestError> {
        let backend = TestBackend::new(width, 12);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        hide_columns(&mut app, hide);
        terminal.draw(|frame| app.render(frame))?;
        buffer_to_string(&terminal)
    }

    /// A column the width cannot show must cost exactly what a hidden column
    /// costs: nothing.
    ///
    /// Ticket #151. The layout used to balance its arithmetic by giving the
    /// identity columns whatever was left over, including nothing. Measured
    /// across the reachable range, Source and Destination were `Length(0)` at
    /// every width from the 40-column floor through 70; From was 0 through 62
    /// and To through 61; and all four sat between 1 and 6 cells up to 82 —
    /// the committed 80-column snapshots recorded `Sourc Desti` headers over
    /// cells reading `10.0.`. ratatui draws a zero-width column as a header
    /// cell of no width, then still charges the `column_spacing(1)` cell that
    /// follows it: a border consumed for a column that shows nothing.
    ///
    /// The property proved here is stronger than "no empty header". Rendering
    /// at a narrow width with all eleven columns switched on must produce the
    /// SAME buffer as rendering with the unshowable ones switched off in the
    /// F10 selector. A zero-width column would still spend its spacing cell
    /// and shift every column after it, so the two buffers could not match —
    /// which is exactly how this test fails if the behavior comes back.
    #[test]
    fn narrow_call_list_drops_unshowable_columns_instead_of_laying_them_out_empty()
    -> Result<(), TestError> {
        // 62 is the width the ticket named: below it From/To/Source/Dest are
        // all zero. 80 is the default terminal, where the address pair was
        // five cells wide — enough to draw `10.0.` and no more.
        // Indices are COLUMN_LABELS order: 2 From, 3 To, 4 Source, 5 Dest.
        // At 62 the row now keeps From and To and drops Duration with the
        // address pair (the fixed drop order in `compute_column_widths`).
        for (width, unshowable) in [(62u16, &[4usize, 5, 10][..]), (80, &[4usize, 5][..])] {
            let laid_out_by_width = render_call_list_at(width, &[])?;
            let hidden_by_user = render_call_list_at(width, unshowable)?;
            assert_eq!(
                laid_out_by_width, hidden_by_user,
                "at {width} cols the columns {unshowable:?} cannot be shown legibly, so \
                 the layout must drop them and the render must be identical to hiding \
                 them. It is not, which means they are still being laid out — at zero \
                 or near-zero width, spending their spacing cells and shifting every \
                 column after them.\n--- all columns enabled ---\n{laid_out_by_width}\
                 \n--- unshowable columns hidden ---\n{hidden_by_user}"
            );
        }
        Ok(())
    }

    /// The dropped columns leave no header behind, and the ones that survive
    /// gain the space.
    ///
    /// The buffer-equality gate above proves the columns cost nothing; this
    /// one names what the reader sees. At 62 cols the address pair and the
    /// Duration column are not drawn at all, and From and To are. At 80 the
    /// address pair is gone and From/To inherit its
    /// cells, so the fixture user parts render whole instead of as the
    /// four-cell stubs the old layout allowed.
    #[test]
    fn dropped_columns_leave_no_header_and_the_survivors_take_the_space() -> Result<(), TestError> {
        let narrow = render_call_list_at(62, &[])?;
        for label in ["Source", "Destination", "Dur"] {
            assert!(
                !narrow.contains(label),
                "at 62 cols the {label} column cannot be shown and must not print a \
                 header:\n{narrow}"
            );
        }
        assert!(
            narrow.contains("From") && narrow.contains("State") && narrow.contains("PDD"),
            "From, State and PDD must still be drawn at 62 cols:\n{narrow}"
        );

        let default_width = render_call_list_at(80, &[])?;
        assert!(
            !default_width.contains("Sourc"),
            "at 80 cols a Source column is at most five cells wide — it cannot hold any \
             IPv4 address — so it must be dropped:\n{default_width}"
        );
        assert!(
            default_width.contains("From") && default_width.contains("1001"),
            "at 80 cols From/To inherit the address columns' cells and must render the \
             caller whole:\n{default_width}"
        );
        Ok(())
    }

    /// The call list's timing column is headed by what it shows, and the
    /// header follows `t` through every timestamp mode.
    ///
    /// It was a fixed "Date" (reported 2026-09-19): the default mode prints
    /// `+N.NNNs` since the previous dialog, and the absolute mode prints only
    /// the start time `HH:MM:SS`, so no mode ever showed a date. The data
    /// check ties each header to the values under it, so a header that
    /// changed while the column did not would still fail.
    #[test]
    fn the_timing_column_header_names_the_timestamp_mode() -> Result<(), TestError> {
        let mut app = test_app_with_dialogs()?;
        // The default, then each press of `t`. Scaled has no call-list
        // rendering of its own and prints the previous-dialog delta, so it
        // carries that header.
        let expected = [
            ("+Prev", "default"),
            ("+First", "after 1 x t"),
            ("+Prev", "after 2 x t (Scaled)"),
            ("Start", "after 3 x t"),
            ("+Prev", "after 4 x t"),
        ];
        for (presses, (label, when)) in expected.iter().enumerate() {
            if presses > 0 {
                app.handle_key(KeyCode::Char('t'));
            }
            let mut terminal = Terminal::new(TestBackend::new(130, 40))?;
            terminal.draw(|frame| app.render(frame))?;
            let screen = buffer_to_string(&terminal)?;
            let header = screen
                .lines()
                .find(|l| l.contains("Msgs"))
                .ok_or_else(|| format!("no call-list header row:\n{screen}"))?;
            assert!(
                header.split_whitespace().any(|w| w == *label),
                "{when}: the timing column must be headed {label}:\n{header}"
            );
            assert!(
                !header.contains("Date"),
                "{when}: no timestamp mode shows a date:\n{header}"
            );
            let is_clock = |w: &str| {
                w.len() == 8
                    && w.chars().enumerate().all(|(i, c)| {
                        if i == 2 || i == 5 {
                            c == ':'
                        } else {
                            c.is_ascii_digit()
                        }
                    })
            };
            let is_delta = |w: &str| w.starts_with('+') && w.ends_with('s');
            let rows: Vec<&str> = screen.lines().filter(|l| l.contains("INVITE")).collect();
            assert!(
                !rows.is_empty(),
                "fixture dialogs must be listed:\n{screen}"
            );
            for row in rows {
                let shape_ok = if *label == "Start" {
                    row.split_whitespace().any(is_clock)
                } else {
                    row.split_whitespace().any(is_delta)
                };
                assert!(
                    shape_ok,
                    "{when}: a {label} column must hold matching values:\n{row}"
                );
            }
        }
        Ok(())
    }

    /// Snapshot: empty stream list.
    #[test]
    fn stream_list_empty() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::new_test();
        app.handle_key(crossterm::event::KeyCode::Tab); // switch to stream list

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: quality dashboard (`D`) with dialogs but no RTP streams.
    #[test]
    fn quality_dashboard_no_streams() -> Result<(), TestError> {
        let backend = TestBackend::new(130, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::Char('D')); // open dashboard

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: quality dashboard with the two fixture RTP streams.
    #[test]
    fn quality_dashboard_with_streams() -> Result<(), TestError> {
        let backend = TestBackend::new(130, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_streams()?;
        app.handle_key(crossterm::event::KeyCode::Char('D')); // open dashboard

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Rendering the dashboard on a 10x3 terminal must not panic or underflow (no snapshot taken).
    #[test]
    fn quality_dashboard_survives_tiny_terminal() -> Result<(), TestError> {
        // render-robustness: a 10x3 terminal must not panic or underflow
        let backend = TestBackend::new(10, 3);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_streams()?;
        app.handle_key(crossterm::event::KeyCode::Char('D'));
        terminal.draw(|frame| app.render(frame))?;
        Ok(())
    }

    /// Snapshot: stream list showing a dialog-linked stream and an orphaned one.
    #[test]
    fn stream_list_with_streams() -> Result<(), TestError> {
        let backend = TestBackend::new(130, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_streams()?;
        app.handle_key(crossterm::event::KeyCode::Tab); // switch to stream list

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    // M4/T4.2: the StreamDetail view was the one view with no snapshot.
    /// Snapshot: `StreamDetail` view, under per-feature names because the audio build adds a "P Play" footer entry.
    #[test]
    fn stream_detail_view() -> Result<(), TestError> {
        let backend = TestBackend::new(130, 40);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_streams()?;
        app.handle_key(crossterm::event::KeyCode::Tab); // CallList -> StreamList
        app.handle_key(crossterm::event::KeyCode::Enter); // open StreamDetail of selected stream

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        // The F-key footer hint differs by feature: the `audio` build adds a
        // "P Play" entry. Snapshot under a feature-specific name so both the
        // headless (no-audio) build and the full (audio) build stay green.
        #[cfg(feature = "audio")]
        insta::assert_snapshot!("stream_detail_view_audio", output);
        #[cfg(not(feature = "audio"))]
        insta::assert_snapshot!("stream_detail_view_noaudio", output);
        Ok(())
    }

    /// Snapshot: call flow ladder of the first fixture dialog.
    #[test]
    fn call_flow_basic() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        // Select first dialog and open call flow
        app.handle_key(crossterm::event::KeyCode::Enter);

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: an operator note on the INVITE. The ladder marks the row
    /// with `✎` beside its timestamp, and the note sits in its own pane under
    /// the flow, titled as not being sipnab's analysis.
    #[test]
    fn call_flow_operator_note_pane() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let mut invite = make_invite("note-snap@test", "1001", "1002", t0)?;
        invite.frame = Some(sipnab::capture::resolve::parse_pointer(
            "call.pcap#0@00000000000000a1",
        )?);
        let ok = make_response(
            "note-snap@test",
            200,
            "OK",
            "INVITE",
            t0 + TimeDelta::milliseconds(80),
        )?;
        let mut app = App::with_processed_messages(vec![invite, ok]);
        app.handle_key(KeyCode::Enter);
        app.handle_key(KeyCode::Char('C'));
        for c in "the far end answered before the 183".chars() {
            app.handle_key(KeyCode::Char(c));
        }
        app.handle_key(KeyCode::Enter);

        let mut terminal = Terminal::new(TestBackend::new(100, 30))?;
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        assert!(
            output.contains("operator note — not sipnab analysis"),
            "the pane's title must say what it is:\n{output}"
        );
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// The `h` key cycles header-name display (as captured → expanded →
    /// compact) as a purely visual transform: the same message renders
    /// with `f:`/`i:` in compact mode and `From:`/`Call-ID:` again after
    /// cycling back, regardless of the wire form in the capture.
    #[test]
    fn raw_message_header_form_toggle_is_display_only() -> Result<(), TestError> {
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::Char('r')); // open raw view
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;

        terminal.draw(|frame| app.render(frame))?;
        let as_captured = buffer_to_string(&terminal)?;
        assert!(as_captured.contains("From:"), "got:\n{as_captured}");

        // h, h → compact display.
        app.handle_key(crossterm::event::KeyCode::Char('h'));
        app.handle_key(crossterm::event::KeyCode::Char('h'));
        terminal.draw(|frame| app.render(frame))?;
        let compact = buffer_to_string(&terminal)?;
        assert!(
            compact.contains("f: \"1001\"") && compact.contains("i: call-1@test"),
            "compact forms shown, got:\n{compact}"
        );
        assert!(!compact.contains("From:"), "got:\n{compact}");

        // h → back to as-captured: the full names return (display only,
        // nothing was mutated).
        app.handle_key(crossterm::event::KeyCode::Char('h'));
        terminal.draw(|frame| app.render(frame))?;
        let restored = buffer_to_string(&terminal)?;
        assert!(restored.contains("From:"), "got:\n{restored}");
        Ok(())
    }

    /// Field report: OpenSIPS' default provisional reason ("100 trying --
    /// your call is important to us", 42 chars) rendered as a blank arrow
    /// in the ladder because labels wider than the pipe gap were dropped.
    /// The truncated label must be visible on the arrow row.
    #[test]
    fn call_flow_long_reason_phrase_stays_visible() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let messages = vec![
            make_invite("long-reason@test", "1001", "1002", t0)?,
            make_response(
                "long-reason@test",
                100,
                "trying -- your call is important to us",
                "INVITE",
                t0 + chrono::TimeDelta::milliseconds(20),
            )?,
        ];
        let mut app = App::with_processed_messages(messages);
        app.handle_key(crossterm::event::KeyCode::Enter);

        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        assert!(
            output.contains("100 trying"),
            "the 100's reason must be visible (truncated) on the arrow, got:\n{output}"
        );
        Ok(())
    }

    /// Snapshot: Tab moves focus to the detail pane; asserts the "Focus: Detail" indicator first.
    #[test]
    fn call_flow_split_focus_detail() -> Result<(), TestError> {
        // Open the call flow split, then Tab to focus the detail pane. The
        // status line should read "Focus: Detail" and the detail border should
        // be highlighted — locked in by the snapshot.
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Enter); // open call flow
        app.handle_key(KeyCode::Tab); // focus detail pane

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        assert!(
            output.contains("Focus: Detail"),
            "focus indicator missing:\n{output}"
        );
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: on a 100x10 terminal the detail pane overflows, so the scrollbar thumb must appear.
    #[test]
    fn call_flow_detail_scrollbar_on_overflow() -> Result<(), TestError> {
        // A short terminal forces the detail pane to overflow, so the vertical
        // scrollbar (thumb glyph) must appear on the right border.
        let backend = TestBackend::new(100, 10);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Enter); // open call flow (split on by default)

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        assert!(
            output.contains('\u{2588}'),
            "scrollbar thumb missing:\n{output}"
        );
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: raw message view reached via call list, call flow, Enter.
    #[test]
    fn raw_message_view() -> Result<(), TestError> {
        let backend = TestBackend::new(90, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        // Navigate: call list -> call flow -> raw message
        app.handle_key(crossterm::event::KeyCode::Enter); // open call flow
        app.handle_key(crossterm::event::KeyCode::Enter); // open raw message at scroll 0

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: Help view (version pinned to "0.0.0-test" keeps it deterministic).
    #[test]
    fn help_view() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 40);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::new_test();
        app.handle_key(crossterm::event::KeyCode::F(1)); // open help

        terminal.draw(|frame| app.render(frame))?;

        // `App::new_test()` pins the version to a fixed "0.0.0-test", so the
        // help view no longer embeds the build's git commit / feature list and
        // the snapshot is deterministic without any post-render redaction.
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// A long version string (release tag + dirty marker + the full feature
    /// list, e.g. a dirty build sitting on a release tag) must not wrap inside
    /// the help box and shove the last keybinding off the bottom. Regression
    /// test for the non-deterministic `help_view` snapshot: the version line is
    /// truncated to a single row so it can never wrap and shove the rest of the
    /// help down. (The help itself is scrollable, so not every binding is on
    /// screen at once — this asserts the *version line* behavior specifically.)
    #[test]
    fn help_view_long_version_does_not_wrap() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 40);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::new_test();
        app.set_version_for_test(
            "0.4.3 (v0.4.3 a84ac0ca-dirty) features: native,tui,audio,tls,hep,api,mcp,mcp-http",
        );
        app.handle_key(crossterm::event::KeyCode::F(1)); // open help

        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;

        // The version line is present (truncated to one row).
        assert!(
            output.contains("v0.4.3 (v0.4.3 a84ac0ca-dirty) features:"),
            "version line missing from help box:\n{output}"
        );
        // It must NOT wrap: the feature-list tail must not leak onto its own row.
        assert!(
            !output.contains("\u{2502}native,tui"),
            "version line wrapped instead of being truncated:\n{output}"
        );
        // Because the version stayed on one row, the first section header is
        // still visible immediately below it (not pushed off by a wrap).
        assert!(
            output.contains("CALL LIST:"),
            "a wrapped version line pushed the help body down:\n{output}"
        );
        Ok(())
    }

    /// The help view names the libpcap this binary runs, on its own row under
    /// the version, so an operator at the console can see whether its libpcap
    /// names netmap before typing a `netmap:` device.
    #[test]
    fn help_view_shows_the_libpcap_line() -> Result<(), TestError> {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::new_test();
        app.set_libpcap_for_test(
            "libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3 and netmap); \
             alternate capture backends named: netmap",
        );
        app.handle_key(crossterm::event::KeyCode::F(1)); // open help

        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        let rows: Vec<&str> = output.lines().collect();
        let version_row = rows
            .iter()
            .position(|r| r.contains("v0.0.0-test"))
            .ok_or_else(|| format!("version row missing:\n{output}"))?;
        assert!(
            rows[version_row + 1].contains(
                "libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3 and netmap); \
                 alternate capture backends named: netmap"
            ),
            "the row under the version must be the libpcap line:\n{output}"
        );
        Ok(())
    }

    /// The F1 help exceeds an 80x40 screen, so it must be scrollable: bindings
    /// in later sections become visible after scrolling down.
    #[test]
    fn help_view_scrolls_to_later_sections() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 40);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::new_test();
        app.handle_key(crossterm::event::KeyCode::F(1)); // open help

        // At the top, a CALL FLOW-only binding is below the fold.
        terminal.draw(|frame| app.render(frame))?;
        assert!(!buffer_to_string(&terminal)?.contains("Export Mermaid sequence diagram"));

        // Scroll down a page; the later section comes into view.
        for _ in 0..40 {
            app.handle_key(crossterm::event::KeyCode::PageDown);
        }
        terminal.draw(|frame| app.render(frame))?;
        let scrolled = buffer_to_string(&terminal)?;
        assert!(
            scrolled.contains("COPY & PASTE:")
                && scrolled.contains("Shift+drag bypasses capture in many terminals."),
            "scrolling did not reveal the end of the help:\n{scrolled}"
        );
        Ok(())
    }

    /// Snapshot: call list narrowed by an applied From filter of "1003".
    #[test]
    fn call_list_with_filter_active() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;

        // Open filter dialog, type From filter "1003", and apply it
        app.handle_key(crossterm::event::KeyCode::F(7)); // open filter
        // Type "1003" into the SIP From field (focused by default)
        for c in "1003".chars() {
            app.handle_key(crossterm::event::KeyCode::Char(c));
        }
        app.handle_key(crossterm::event::KeyCode::Enter); // apply filter

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    // ── Status line 2: the BPF slot ────────────────────────────────────
    //
    // The slot is rendered from `App::bpf_filter`, which for the life of the
    // status bar nothing ever set: the field was settable, so a test that
    // called the setter would have passed against the broken binary. These
    // build the `App` the way `run_tui_with_pause` does — through
    // `TuiOptions::into_app` — and read the drawn row, so what they gate is
    // the wiring and not the setter.

    /// Build the session `App` from options exactly as the TUI's event loop
    /// does, then draw one frame and return status line 2 (the second row).
    fn status_line2_for(bpf_filter: &str, width: u16) -> Result<String, TestError> {
        let options = sipnab::tui::TuiOptions {
            bpf_filter: bpf_filter.to_string(),
            ..Default::default()
        };
        let mut app = options.into_app(
            Arc::new(RwLock::new(DialogStore::new(100, false))),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );
        let mut terminal = Terminal::new(TestBackend::new(width, 12))?;
        terminal.draw(|frame| app.render(frame))?;
        Ok(buffer_to_string(&terminal)?
            .lines()
            .nth(1)
            .unwrap_or_default()
            .to_string())
    }

    /// The filter the capture is running with is drawn in the BPF slot. An
    /// operator asking why the call list is short reads this row, and for
    /// every session before this wiring existed it was blank.
    #[test]
    fn the_capture_filter_is_drawn_in_the_bpf_slot() -> Result<(), TestError> {
        let row = status_line2_for("udp port 5060", 80)?;
        assert!(
            row.contains("Capture filter (BPF): udp port 5060"),
            "the filter the capture compiled is not on the row: {row:?}"
        );
        Ok(())
    }

    /// A live capture given no filter still runs one — `bootstrap::plan`
    /// generates it from `--portrange` — and that generated expression is
    /// what the kernel enforces, so it is what the slot shows. Blank has to
    /// keep meaning "no filter was compiled". It is wider than any terminal,
    /// so the row ends in the cut marker rather than at an arbitrary column.
    #[test]
    fn the_generated_live_filter_fills_the_slot_instead_of_leaving_it_blank()
    -> Result<(), TestError> {
        let generated = sipnab::app::bootstrap::auto_bpf_filter(5060, 5061, &[]);
        let row = status_line2_for(&generated, 80)?;
        assert!(
            row.contains("Capture filter (BPF): portrange 5060-5061 or"),
            "the generated filter is not on the row: {row:?}"
        );
        assert!(
            row.ends_with('…'),
            "an expression too wide for the row was cut without a marker: {row:?}"
        );
        Ok(())
    }

    /// A capture with no compiled filter says `none` in the slot, which is
    /// the only thing that may render there as `none` — the reading "nothing
    /// was filtered" has to stay true, and a bare label read as a rendering
    /// fault.
    #[test]
    fn a_capture_with_no_filter_says_none_in_the_bpf_slot() -> Result<(), TestError> {
        let row = status_line2_for("", 80)?;
        assert!(
            row.trim_end().ends_with("Capture filter (BPF): none"),
            "something was drawn for a capture that compiled no filter: {row:?}"
        );
        Ok(())
    }

    /// The capture-mode label resolved at startup reaches status line 1. The
    /// bar said `Online (any)` for every session, a `-I` file read included,
    /// because nothing handed the label to the `App`.
    #[test]
    fn the_startup_capture_label_reaches_status_line1() -> Result<(), TestError> {
        let options = sipnab::tui::TuiOptions {
            capture_mode: Some("Offline (incident.pcap)".to_string()),
            ..Default::default()
        };
        let mut app = options.into_app(
            Arc::new(RwLock::new(DialogStore::new(100, false))),
            Arc::new(RwLock::new(StreamStore::new(100))),
        );
        let mut terminal = Terminal::new(TestBackend::new(100, 12))?;
        terminal.draw(|frame| app.render(frame))?;
        let row = buffer_to_string(&terminal)?
            .lines()
            .next()
            .unwrap_or_default()
            .to_string();
        assert!(row.contains("File: incident.pcap"), "{row:?}");
        Ok(())
    }

    /// Snapshot: a list containing only a failed (503) dialog, locking in the failure styling.
    #[test]
    fn call_list_failed_dialog_styling() -> Result<(), TestError> {
        // Render with only failed dialogs to verify the styling appears
        let t0 = base_ts()?;
        let messages = vec![
            make_invite("fail-only@test", "1003", "1004", t0)?,
            make_response(
                "fail-only@test",
                503,
                "Service Unavailable",
                "INVITE",
                t0 + TimeDelta::seconds(1),
            )?,
        ];
        let mut app = App::with_processed_messages(messages);

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: statistics view over the three fixture dialogs at 60x20.
    #[test]
    fn statistics_view() -> Result<(), TestError> {
        let backend = TestBackend::new(60, 20);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::Char('s')); // open stats

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the top-talkers ranking, opened with `p`. Ranks the fixture's
    /// participants by source IP (PAR4).
    #[test]
    fn talkers_view() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::Char('g')); // open talkers
        assert_eq!(app.current_view(), &sipnab::tui::View::Talkers);

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the carrier-metrics table (ASR/NER/ACD by destination IP),
    /// opened with `m` (PAR4).
    #[test]
    fn carrier_metrics_view() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::Char('m')); // open carrier metrics
        assert_eq!(app.current_view(), &sipnab::tui::View::CarrierMetrics);

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the two-call comparison, opened with `c` after checking two
    /// calls with Space. The fixture's completed call and its failed (503) call
    /// differ on state, final status and message count, so those rows are
    /// flagged `(differs)` and the differences line names them (PAR4).
    #[test]
    fn compare_view() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::Char(' ')); // check the first call
        app.handle_key(crossterm::event::KeyCode::Down);
        app.handle_key(crossterm::event::KeyCode::Char(' ')); // check the second call
        app.handle_key(crossterm::event::KeyCode::Char('c')); // open the comparison
        assert!(
            matches!(app.current_view(), sipnab::tui::View::CompareDialogs { .. }),
            "expected the comparison view, got {:?}",
            app.current_view()
        );

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the per-endpoint rollup, opened with `e` on the selected call.
    /// Shows everything that call's source address did — dialog counts by method
    /// and state, INVITE outcomes, registration, banners and media (PAR4). The
    /// cache is empty in a unit test (no event loop ran `sync_caches`), so the
    /// render's direct-scan fallback supplies the real report.
    #[test]
    fn endpoint_view() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::Char('e')); // open endpoint rollup
        assert!(
            matches!(app.current_view(), sipnab::tui::View::EndpointRollup { .. }),
            "expected the endpoint rollup, got {:?}",
            app.current_view()
        );

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the call-volume histogram, opened with `b`. The fixture's three
    /// dialogs fall in one 60s bucket, so it draws a single full-width bar (PAR4).
    #[test]
    fn call_volume_view() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::Char('b')); // open call volume
        assert_eq!(app.current_view(), &sipnab::tui::View::CallVolume);

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the SDP offer/answer timeline, opened with `o` on the selected
    /// call. The fixture's calls carry no SDP, so it renders the empty-state
    /// line — proving the view opens and renders; the rich rendering is covered
    /// by the `sdp_timeline_text` unit test (PAR4).
    #[test]
    fn sdp_timeline_view() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::Char('o')); // open SDP timeline
        assert!(
            matches!(app.current_view(), sipnab::tui::View::SdpTimeline { .. }),
            "expected the SDP timeline, got {:?}",
            app.current_view()
        );

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the RFC-conformance findings, opened with `f` on the selected
    /// call, linting the fixture dialog through the shared catalog (PAR4).
    #[test]
    fn conformance_view() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::Char('f')); // open RFC conformance
        assert!(
            matches!(app.current_view(), sipnab::tui::View::Conformance { .. }),
            "expected the conformance view, got {:?}",
            app.current_view()
        );

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the F7 filter popup over an empty call list.
    #[test]
    fn filter_dialog_popup() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::new_test();
        app.handle_key(crossterm::event::KeyCode::F(7)); // open filter popup

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the F7 popup after Enter refused a typed Expression: the
    /// field keeps the text, the parser's headline and hint are shown, and
    /// the cursor sits where the parser stopped (#841).
    #[test]
    fn filter_dialog_expression_error_popup() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::new_test();
        app.handle_key(crossterm::event::KeyCode::F(7));
        for _ in 0..9 {
            app.handle_key(crossterm::event::KeyCode::Tab);
        }
        for c in "msg_count > 5 AND msgcount < 9".chars() {
            app.handle_key(crossterm::event::KeyCode::Char(c));
        }
        app.handle_key(crossterm::event::KeyCode::Enter);

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the F7 popup with an Expression typed and not yet applied:
    /// the first screen of the how-to (#841).
    #[test]
    fn filter_dialog_expression_typed_popup() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::F(7));
        for _ in 0..9 {
            app.handle_key(crossterm::event::KeyCode::Tab);
        }
        for c in "from.user =~ '1003' OR msg_count > 3".chars() {
            app.handle_key(crossterm::event::KeyCode::Char(c));
        }

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the F7 popup with `F1`'s field help shown: the Filter DSL's
    /// fields, operators and combining words in place of the method boxes.
    #[test]
    fn filter_dialog_field_help_popup() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::new_test();
        app.handle_key(crossterm::event::KeyCode::F(7));
        app.handle_key(crossterm::event::KeyCode::F(1));

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: `Y` in the call list after an Expression was applied: the
    /// command line it copied, shown over the list, and the copy's outcome on
    /// the status line.
    ///
    /// The copy runs on a worker thread. This snapshot used to show
    /// "Copying…" or the outcome depending on which finished first, and
    /// failed CI that way (TUI-SNAPSHOT-COPY-RACE). The fake copy here is
    /// slow on purpose, so the frame shows the outcome only because
    /// `handle_key` waits for the worker.
    #[test]
    fn call_list_copied_command_line_popup() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.use_slow_test_clipboard_for_test();
        app.handle_key(crossterm::event::KeyCode::F(7));
        for _ in 0..9 {
            app.handle_key(crossterm::event::KeyCode::Tab);
        }
        for c in "from.user =~ '1003' OR msg_count > 3".chars() {
            app.handle_key(crossterm::event::KeyCode::Char(c));
        }
        app.handle_key(crossterm::event::KeyCode::Enter);
        app.handle_key(crossterm::event::KeyCode::Char('Y'));

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the call list under an applied Expression, with status
    /// line 3 naming it (#841).
    #[test]
    fn call_list_with_expression_active() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::F(7));
        for _ in 0..9 {
            app.handle_key(crossterm::event::KeyCode::Tab);
        }
        for c in "from.user =~ '1003' OR msg_count > 3".chars() {
            app.handle_key(crossterm::event::KeyCode::Char(c));
        }
        app.handle_key(crossterm::event::KeyCode::Enter);

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the F2 save popup, with the path overridden for determinism.
    #[test]
    fn save_dialog_popup() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(crossterm::event::KeyCode::F(2)); // open save popup
        // Override the timestamp-based path for deterministic snapshots
        app.set_save_path("/tmp/sipnab_20240615_120000.pcap");

        terminal.draw(|frame| app.render(frame))?;

        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// At 80x24 the save dialog is taller than the screen. The path, the
    /// selection count and the key line stay on screen whichever format is
    /// selected; only the format list scrolls. Before, the dialog scrolled as
    /// a whole, so the count and the keys fell off the bottom and selecting a
    /// late format (WAV) pushed the path off the top.
    #[test]
    fn save_dialog_keeps_path_count_and_keys_visible_at_80x24() -> Result<(), TestError> {
        for tabs in [0usize, 9, 12] {
            let backend = TestBackend::new(80, 24);
            let mut terminal = Terminal::new(backend)?;
            let mut app = test_app_with_dialogs()?;
            app.handle_key(crossterm::event::KeyCode::F(2));
            app.set_save_path("/tmp/sipnab_20240615_120000.pcap");
            for _ in 0..tabs {
                app.handle_key(crossterm::event::KeyCode::Tab);
            }
            terminal.draw(|frame| app.render(frame))?;
            let out = buffer_to_string(&terminal)?;
            for needle in ["Save to:", "all are saved", "[Enter] Save", "\u{25B8} "] {
                assert!(
                    out.contains(needle),
                    "after {tabs} Tab(s) {needle:?} is off screen:\n{out}"
                );
            }
        }
        Ok(())
    }

    // ── Helper: SDP-containing message constructors ───────────────────

    /// Build an INVITE with SDP body.
    ///
    /// # Returns
    /// The parsed INVITE offering PCMU/PCMA audio on port 20000, or an error
    /// on parse failure.
    fn make_invite_with_sdp(
        call_id: &str,
        from: &str,
        to: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let sdp = "v=0\r\n\
                   o=- 123456 654321 IN IP4 10.0.0.1\r\n\
                   s=-\r\n\
                   c=IN IP4 10.0.0.1\r\n\
                   t=0 0\r\n\
                   m=audio 20000 RTP/AVP 0 8\r\n\
                   a=rtpmap:0 PCMU/8000\r\n\
                   a=rtpmap:8 PCMA/8000\r\n";
        let headers = format!(
            "INVITE sip:{}@10.0.0.2 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-{}\r\n\
             From: <sip:{}@10.0.0.1>;tag=t1\r\n\
             To: <sip:{}@10.0.0.2>\r\n\
             Call-ID: {}\r\n\
             CSeq: 1 INVITE\r\n\
             Content-Type: application/sdp\r\n\
             Content-Length: {}\r\n\
             \r\n\
             {}",
            to,
            call_id,
            from,
            to,
            call_id,
            sdp.len(),
            sdp
        );
        let raw = headers.into_bytes();
        Ok(sipnab::sip::parser::parse_sip(
            &raw,
            ts,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            5060,
            5060,
            sipnab::capture::parse::TransportProto::Udp,
        )?)
    }

    /// Create an app with SDP-containing dialogs.
    ///
    /// # Returns
    /// An `App` with one dialog: an SDP-bearing INVITE plus its 200 OK.
    fn test_app_with_sdp_dialogs() -> Result<App, TestError> {
        let t0 = base_ts()?;
        let messages = vec![
            make_invite_with_sdp("sdp-call@test", "2001", "2002", t0)?,
            make_response(
                "sdp-call@test",
                200,
                "OK",
                "INVITE",
                t0 + TimeDelta::seconds(2),
            )?,
        ];
        Ok(App::with_processed_messages(messages))
    }

    // ── Call List Rendering ───────────────────────────────────────────

    /// Snapshot: call list after hiding the first (#) column via the column selector.
    #[test]
    fn call_list_column_hidden() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        // Hide the first column (#) via column selector
        app.handle_key(KeyCode::F(10)); // open column selector
        app.handle_key(KeyCode::Char(' ')); // toggle column 0 (Index)
        app.handle_key(KeyCode::Enter); // close selector
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: call list after one `t` press. Delta-prev is the default,
    /// so one press lands on Delta-first — the test and its snapshot are
    /// named for what they actually render.
    #[test]
    fn call_list_timestamp_delta_first() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Char('t')); // DeltaPrev (default) -> DeltaFirst
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: call list after two `t` presses. Delta-prev is the default,
    /// so two presses land on Scaled — the test and its snapshot are named
    /// for what they actually render.
    #[test]
    fn call_list_timestamp_scaled() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Char('t')); // DeltaPrev (default) -> DeltaFirst
        app.handle_key(KeyCode::Char('t')); // DeltaFirst -> Scaled
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: call list sorted by the Method column via `>`.
    #[test]
    fn call_list_sort_by_method() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Char('>')); // sort by next column (Method)
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: two rows check-selected with Space.
    #[test]
    fn call_list_multi_selected() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Char(' ')); // select row 0
        app.handle_key(KeyCode::Down);
        app.handle_key(KeyCode::Char(' ')); // select row 1
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    // Every call-list row shows a [ ]/[*] selection checkbox
    // so users can see and pick which dialogs to act on (e.g. save).
    /// Every row renders a selection checkbox: the checked row shows [*], others [ ] .
    #[test]
    fn call_list_selection_checkbox_visible() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Char(' ')); // check row 0
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        // The checked row shows [*]; unchecked rows show [ ].
        assert!(
            output.contains("[*]"),
            "expected a checked [*] row:\n{output}"
        );
        assert!(
            output.contains("[ ]"),
            "expected unchecked [ ] rows:\n{output}"
        );
        Ok(())
    }

    /// Snapshot: call list with autoscroll toggled off via `A`.
    #[test]
    fn call_list_autoscroll_off() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Char('A')); // toggle autoscroll off
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: call list while capture is paused via `p`.
    #[test]
    fn call_list_paused() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Char('p')); // pause
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the status line reports the new timestamp mode after `t`.
    #[test]
    fn call_list_status_error() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Char('t')); // cycle timestamp → status message
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: search prompt active with "test" typed.
    #[test]
    fn call_list_search_active() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Char('/')); // activate search
        for c in "test".chars() {
            app.handle_key(KeyCode::Char(c));
        }
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the F10 column selector popup.
    #[test]
    fn call_list_column_selector_popup() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::F(10)); // open column selector
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    // ── Call Flow Rendering ───────────────────────────────────────────

    /// Snapshot: call flow after one `t` press. Delta-prev is the default,
    /// so one press lands on Delta-first — the test and its snapshot are
    /// named for what they actually render.
    #[test]
    fn call_flow_timestamp_delta_first() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Enter); // open call flow
        app.handle_key(KeyCode::Char('t')); // DeltaPrev (default) -> DeltaFirst timestamps
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: call flow in CallId color mode via `c`.
    #[test]
    fn call_flow_color_callid() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Enter);
        app.handle_key(KeyCode::Char('c')); // CallId color mode
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: call flow with the raw-preview split toggled off via `R`.
    #[test]
    fn call_flow_raw_preview_off() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Enter);
        app.handle_key(KeyCode::Char('R')); // toggle raw preview off
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: call flow in extended mode via `x`.
    #[test]
    fn call_flow_extended_flow() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Enter);
        app.handle_key(KeyCode::Char('x')); // extended flow toggle
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: SDP-bearing call flow in SDP Summary mode (`d`).
    #[test]
    fn call_flow_sdp_summary() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_sdp_dialogs()?;
        app.handle_key(KeyCode::Enter); // open call flow
        app.handle_key(KeyCode::Char('d')); // SDP Summary mode
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: SDP-bearing call flow in SDP Full mode (`d` twice).
    #[test]
    fn call_flow_sdp_full() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_sdp_dialogs()?;
        app.handle_key(KeyCode::Enter);
        app.handle_key(KeyCode::Char('d')); // Summary
        app.handle_key(KeyCode::Char('d')); // Full
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    // ── Other Views ───────────────────────────────────────────────────

    /// Snapshot: statistics view with no dialogs.
    #[test]
    fn statistics_view_empty() -> Result<(), TestError> {
        let backend = TestBackend::new(60, 20);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::new_test();
        app.handle_key(KeyCode::Char('s'));
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: diff of messages 0 and 1 of the first dialog.
    #[test]
    fn message_diff_view() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Enter); // open call flow
        app.handle_key(KeyCode::Char(' ')); // select msg 0
        app.handle_key(KeyCode::Down); // move to msg 1
        app.handle_key(KeyCode::Char(' ')); // open diff
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: call list at 60x15, exercising the narrow layout.
    #[test]
    fn narrow_terminal_layout() -> Result<(), TestError> {
        let backend = TestBackend::new(60, 15);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: save popup after cycling to the PCAP-NG format.
    #[test]
    fn save_dialog_pcapng_format() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::F(2));
        app.set_save_path("/tmp/sipnab_20240615_120000.pcap");
        app.handle_key(KeyCode::Tab); // cycle to PcapNg
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: save popup after cycling to the TXT format.
    #[test]
    fn save_dialog_txt_format() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::F(2));
        app.set_save_path("/tmp/sipnab_20240615_120000.pcap");
        app.handle_key(KeyCode::Tab); // PcapNg
        app.handle_key(KeyCode::Tab); // PcapNgAudio
        app.handle_key(KeyCode::Tab); // Txt
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: the F8 settings popup at 120x40.
    #[test]
    fn settings_popup() -> Result<(), TestError> {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::F(8));
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: file-open dialog in manual-path mode with a typed path (browser mode would list the cwd).
    #[test]
    fn file_open_popup() -> Result<(), TestError> {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        // Open the file dialog, switch to manual-path mode for deterministic
        // rendering (the browser mode lists the current working directory),
        // then type a sample path.
        app.handle_key(KeyCode::Char('O'));
        app.handle_key(KeyCode::Tab);
        app.open_path_clear_for_test();
        for c in "/tmp/test.pcap".chars() {
            app.handle_key(KeyCode::Char(c));
        }
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    // ── Save dialog new format snapshots ─────────────────────────────

    /// Snapshot: save popup on the JSON format.
    #[test]
    fn save_dialog_json_format() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::F(2));
        app.set_save_path("/tmp/sipnab_20240615_120000.json");
        // Cycle to Json: Pcap -> PcapNg -> PcapNgAudio -> Txt -> Json = 4 tabs
        app.handle_key(KeyCode::Tab);
        app.handle_key(KeyCode::Tab);
        app.handle_key(KeyCode::Tab);
        app.handle_key(KeyCode::Tab);
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: save popup on the CSV format.
    #[test]
    fn save_dialog_csv_format() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::F(2));
        app.set_save_path("/tmp/sipnab_20240615_120000.csv");
        // Cycle to Csv: 6 tabs
        for _ in 0..6 {
            app.handle_key(KeyCode::Tab);
        }
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: save popup on the HTML format.
    #[test]
    fn save_dialog_html_format() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::F(2));
        app.set_save_path("/tmp/sipnab_20240615_120000.html");
        // Cycle to Html: 7 tabs
        for _ in 0..7 {
            app.handle_key(KeyCode::Tab);
        }
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    /// Snapshot: save popup on the SIPp XML format.
    #[test]
    fn save_dialog_sipp_xml_format() -> Result<(), TestError> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::F(2));
        app.set_save_path("/tmp/sipnab_20240615_120000.xml");
        // Cycle to SippXml: 10 tabs
        for _ in 0..10 {
            app.handle_key(KeyCode::Tab);
        }
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    // ── Call flow timestamp Scaled mode snapshot ─────────────────────

    /// Snapshot: call flow in Scaled timestamp mode (two `t` presses from the Delta-prev default).
    #[test]
    fn call_flow_timestamp_scaled() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Enter); // open call flow
        app.handle_key(KeyCode::Char('t')); // DeltaFirst
        app.handle_key(KeyCode::Char('t')); // Scaled
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    // ── Call flow with mark set ──────────────────────────────────────

    /// Snapshot: call flow with a mark set at message 0 and the selection moved to message 1.
    #[test]
    fn call_flow_with_mark() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Enter); // open call flow
        app.handle_key(KeyCode::Char('m')); // set mark at msg 0
        app.handle_key(KeyCode::Down); // move to msg 1
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }

    // ── Call flow with fold expanded ─────────────────────────────────

    /// Snapshot: call flow with the fold at index 0 expanded via `e`.
    #[test]
    fn call_flow_fold_expanded() -> Result<(), TestError> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend)?;
        let mut app = test_app_with_dialogs()?;
        app.handle_key(KeyCode::Enter); // open call flow
        app.handle_key(KeyCode::Char('e')); // expand fold at index 0
        terminal.draw(|frame| app.render(frame))?;
        let output = buffer_to_string(&terminal)?;
        insta::assert_snapshot!(output);
        Ok(())
    }
}
