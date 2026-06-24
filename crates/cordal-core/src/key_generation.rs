use crate::ids::DeviceId;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceGrantStatus {
    Active,
    Revoked,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyGenerationState {
    current_generation: u64,
    devices: BTreeMap<DeviceId, DeviceGrantStatus>,
}

impl KeyGenerationState {
    pub fn new(current_generation: u64, active_devices: Vec<DeviceId>) -> Self {
        let devices = active_devices
            .into_iter()
            .map(|device_id| (device_id, DeviceGrantStatus::Active))
            .collect();
        Self {
            current_generation,
            devices,
        }
    }

    pub fn current_generation(&self) -> u64 {
        self.current_generation
    }

    pub fn device_status(&self, device_id: &DeviceId) -> DeviceGrantStatus {
        self.devices
            .get(device_id)
            .copied()
            .unwrap_or(DeviceGrantStatus::Unknown)
    }

    pub fn revoke_device(&mut self, device_id: &DeviceId) {
        if self.device_status(device_id) == DeviceGrantStatus::Revoked {
            return;
        }

        self.devices
            .insert(device_id.clone(), DeviceGrantStatus::Revoked);
        self.current_generation += 1;
    }

    pub fn future_recipient_devices(&self) -> Vec<DeviceId> {
        self.devices
            .iter()
            .filter_map(|(device_id, status)| {
                if *status == DeviceGrantStatus::Active {
                    Some(device_id.clone())
                } else {
                    None
                }
            })
            .collect()
    }
}
