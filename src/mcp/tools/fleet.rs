// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `fleet_traffic` and `fleet_alerts`: a fleet center's answers about its
//! members' traffic and alerts.
//!
//! Each tool asks the center `[fleet] center_file` names, through the one
//! client `sipnab fleet traffic` and `sipnab fleet alerts` use
//! ([`crate::app::fleet_query`]), and returns the center's own answer: the
//! rates and alerts are computed by the center from its members' rollups,
//! in one place. The answers hold counts by member, next hop, `To` domain,
//! response class and codec, and alert text the center wrote; no byte of a
//! packet.

use crate::app::fleet_query::{CenterAnswer, TrafficAsk, alerts_target, traffic_target};
use crate::mcp::server::SipnabMcp;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::schemars::JsonSchema;
use rmcp::{tool, tool_router};
use serde::Deserialize;

/// Arguments for `fleet_traffic`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct FleetTrafficParams {
    /// RFC 3339 start. Default: an hour before `to`.
    pub from: Option<String>,
    /// RFC 3339 end. Default: now.
    pub to: Option<String>,
    /// One member only.
    pub member: Option<String>,
    /// Comma list of member, time, next_hop, to_domain, response_class, codec.
    pub group_by: Option<String>,
    /// `time` group width, 60 to 86400 s. Default 3600.
    pub step_secs: Option<u64>,
    /// Most groups, 1 to 1000. Default 100.
    pub limit: Option<usize>,
}

/// Arguments for `fleet_alerts`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct FleetAlertsParams {
    /// Recent window, 1 to 1440 min. Default 15.
    pub recent_mins: Option<u64>,
    /// Baseline before it, 1 to 168 h. Default 6.
    pub baseline_hours: Option<u64>,
}

#[tool_router(router = fleet_router, vis = "pub(crate)")]
impl SipnabMcp {
    /// The fleet's traffic over a window, from the center's rollups.
    ///
    /// # Errors
    ///
    /// No `[fleet] center_file`, or the center could not be asked; a
    /// question the center refused is answered as an error naming its
    /// reason.
    #[tool(
        name = "fleet_traffic",
        description = "A fleet center's traffic from member rollups: \
                       calls, ASR, NER, ACD, setup, MOS, loss, findings. \
                       As GET /v1/fleet/traffic. Needs [fleet] \
                       center_file.",
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    pub async fn fleet_traffic(
        &self,
        Parameters(params): Parameters<FleetTrafficParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let target = traffic_target(&TrafficAsk {
            from: params.from,
            to: params.to,
            member: params.member,
            group_by: params.group_by,
            step_secs: params.step_secs,
            limit: params.limit,
        });
        self.ask_center(target).await
    }

    /// What the center's alert rules find now.
    ///
    /// # Errors
    ///
    /// As [`Self::fleet_traffic`].
    #[tool(
        name = "fleet_alerts",
        description = "A fleet center's alerts now: silent members, a version \
                       split, ASR, MOS or drops off a member's baseline. As \
                       GET /v1/fleet/alerts. Needs [fleet] center_file.",
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    pub async fn fleet_alerts(
        &self,
        Parameters(params): Parameters<FleetAlertsParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.ask_center(alerts_target(params.recent_mins, params.baseline_hours))
            .await
    }
}

impl SipnabMcp {
    /// Ask the center for `target` off the async workers, and return its
    /// answer as the tool's result.
    async fn ask_center(&self, target: String) -> Result<CallToolResult, rmcp::ErrorData> {
        let client = self.fleet_center.clone().ok_or_else(|| {
            rmcp::ErrorData::invalid_request(
                "no fleet center: set [fleet] center_file to a center file (a hosts file with \
                 one [[host]], the center, and a token of scope inventory)",
                None,
            )
        })?;
        let answer = tokio::task::spawn_blocking(move || client.get(&target))
            .await
            .map_err(|e| {
                rmcp::ErrorData::internal_error(format!("the question did not finish: {e}"), None)
            })?;
        match answer {
            Ok(CenterAnswer::Json(json)) => {
                Ok(CallToolResult::success(vec![ContentBlock::json(json)?]))
            }
            // A `400` refused the arguments; anything else is the center's
            // or the center file's, which the caller cannot fix.
            Ok(CenterAnswer::Refused {
                status: 400,
                detail,
            }) => Err(crate::mcp::errors::refuse(
                crate::mcp::errors::Reason::InvalidValue,
                format!("the fleet center answered 400: {detail}"),
            )),
            Ok(CenterAnswer::Refused { status, detail }) => Err(rmcp::ErrorData::internal_error(
                format!("the fleet center answered {status}: {detail}"),
                None,
            )),
            Err(e) => Err(rmcp::ErrorData::internal_error(
                format!("the fleet center could not be asked: {e}"),
                None,
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use parking_lot::RwLock;

    use super::*;
    use crate::rtp::stream_store::StreamStore;
    use crate::sip::dialog_store::DialogStore;
    type TestError = Box<dyn std::error::Error>;

    fn server() -> SipnabMcp {
        SipnabMcp::new(
            Arc::new(RwLock::new(DialogStore::new(10, false))),
            Arc::new(RwLock::new(StreamStore::new(10))),
        )
    }

    #[test]
    fn success_both_tools_are_registered_read_only() -> Result<(), TestError> {
        let router = SipnabMcp::fleet_router();
        for name in ["fleet_traffic", "fleet_alerts"] {
            let tool = router.get(name).ok_or(format!("{name} is registered"))?;
            let annotations = tool.annotations.as_ref().ok_or("annotations")?;
            assert_eq!(
                annotations.read_only_hint,
                Some(true),
                "{name}: a read token reaches it"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn failure_without_a_center_file_the_tool_names_the_key() {
        let got = server()
            .fleet_alerts(Parameters(FleetAlertsParams::default()))
            .await;
        assert!(
            got.is_err_and(|e| e.message.contains("[fleet] center_file")),
            "the refusal names the setting"
        );
    }

    #[tokio::test]
    async fn failure_an_unreachable_center_is_an_error_not_an_empty_answer() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let token = dir.path().join("t.token");
        std::fs::write(&token, "tok\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
        }
        let file = dir.path().join("center.toml");
        // Port 9 (discard) on loopback: nothing answers.
        std::fs::write(
            &file,
            format!(
                "[[host]]\nname = \"c\"\nurl = \"http://127.0.0.1:9\"\ntoken_file = \"{}\"\n",
                token.display()
            ),
        )?;
        let client =
            crate::app::fleet_query::CenterClient::open(&file, std::time::Duration::from_secs(2))?;
        let srv = server().with_fleet_center(Some(Arc::new(client)));
        let got = srv
            .fleet_traffic(Parameters(FleetTrafficParams::default()))
            .await;
        assert!(
            got.is_err_and(|e| e.message.contains("could not be asked")),
            "a center that does not answer is an error"
        );
        Ok(())
    }
}
