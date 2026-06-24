use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceType {
    Personal,
    TemporaryAgentVm,
    ServerRemoteDevBox,
}
