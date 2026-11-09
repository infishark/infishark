//! Device-scoped command history and connection-scoped GATT state.

use std::sync::{Mutex, MutexGuard};

use infishark::{BleDevice, IrCapture, Network};
use serde_json::Value;

use crate::ui::GattRow;

#[derive(Clone, Debug)]
pub(crate) enum Table<T> {
    Missing,
    Ready(Vec<T>),
}

impl<T> Table<T> {
    pub(crate) fn is_loaded(&self) -> bool {
        matches!(self, Self::Ready(_))
    }
    pub(crate) fn rows(&self) -> &[T] {
        match self {
            Self::Missing => &[],
            Self::Ready(rows) => rows,
        }
    }
    pub(crate) fn replace(&mut self, rows: Vec<T>) {
        *self = Self::Ready(rows);
    }
    pub(crate) fn invalidate(&mut self) {
        *self = Self::Missing;
    }
}

impl<T: Clone> Table<T> {
    pub(crate) fn snapshot(&self) -> Vec<T> {
        self.rows().to_vec()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Security {
    pub(crate) encrypted: Option<bool>,
    pub(crate) authenticated: Option<bool>,
    pub(crate) bonded: Option<bool>,
}

impl Security {
    pub(crate) fn from_link(link: &Value) -> Self {
        let flag = |key| link.get(key).and_then(Value::as_bool);
        Self {
            encrypted: flag("encrypted"),
            authenticated: flag("authenticated"),
            bonded: flag("bonded"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GattPhase {
    Unknown,
    Disconnected,
    Connecting {
        peer: String,
    },
    Pairing {
        peer: Option<String>,
    },
    Connected {
        peer: Option<String>,
        security: Security,
    },
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PairingPolicy {
    Off,
    Auto,
    JustWorks,
    Passkey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RemoteTask {
    Wifi,
    BleScan,
    Advertising,
    Server,
    Hid,
    Ir,
    Gatt,
    Provisioning,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TaskPhase {
    Unknown,
    Idle,
    Starting(RemoteTask),
    Active(RemoteTask),
    Uncertain(RemoteTask),
}

impl PairingPolicy {
    pub(crate) fn wire_name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::JustWorks => "justworks",
            Self::Passkey => "passkey",
        }
    }
    pub(crate) fn forced(self) -> bool {
        matches!(self, Self::JustWorks | Self::Passkey)
    }
}

pub(crate) struct Session {
    port: Option<String>,
    identity: Option<(String, String, String)>,
    task_revision: u64,
    pub(crate) generation: u64,
    pub(crate) gatt_phase: GattPhase,
    pub(crate) task: TaskPhase,
    pub(crate) ble: Table<BleDevice>,
    pub(crate) ble_rows: Table<BleDevice>,
    pub(crate) wifi: Table<Network>,
    pub(crate) files: Table<Value>,
    pub(crate) gatt: Table<GattRow>,
    // Captures are host-held artifacts and remain usable on another transmitter.
    pub(crate) ir: Table<IrCapture>,
}

impl Session {
    pub(crate) const fn new() -> Self {
        Self {
            port: None,
            identity: None,
            task_revision: 0,
            generation: 0,
            gatt_phase: GattPhase::Unknown,
            task: TaskPhase::Unknown,
            ble: Table::Missing,
            ble_rows: Table::Missing,
            wifi: Table::Missing,
            files: Table::Missing,
            gatt: Table::Missing,
            ir: Table::Missing,
        }
    }

    pub(crate) fn bind(&mut self, port: &str) {
        if self.port.as_deref() != Some(port) {
            // The first automatic open resolves the device for an operation
            // already in progress. Switching an existing owner cancels its lease.
            let pending = if self.port.is_none() {
                self.task
            } else {
                self.task_revision = self.task_revision.wrapping_add(1);
                TaskPhase::Unknown
            };
            self.port = Some(port.into());
            self.identity = None;
            self.invalidate_device();
            if matches!(pending, TaskPhase::Starting(_)) {
                self.task = pending;
            }
        }
    }

    fn invalidate_device(&mut self) {
        self.ble.invalidate();
        self.ble_rows.invalidate();
        self.wifi.invalidate();
        self.files.invalidate();
        self.connection_changed();
        self.gatt_phase = GattPhase::Unknown;
        self.task = TaskPhase::Unknown;
    }

    pub(crate) fn observe_identity(&mut self, id: &infishark::DeviceFw) {
        let identity = (id.serial.clone(), id.version.clone(), id.mode.clone());
        if self
            .identity
            .as_ref()
            .is_some_and(|previous| previous != &identity)
        {
            let pending = self.task;
            self.invalidate_device();
            if matches!(pending, TaskPhase::Starting(_)) {
                self.task = pending;
            }
        }
        self.identity = Some(identity);
    }

    pub(crate) fn identity_checked(&self) -> bool {
        self.identity.is_some()
    }

    pub(crate) fn port(&self) -> Option<&str> {
        self.port.as_deref()
    }

    pub(crate) fn owns(&self, port: &str, generation: u64) -> bool {
        self.port.as_deref() == Some(port) && self.generation == generation
    }

    pub(crate) fn connection_changed(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.gatt.invalidate();
    }

    pub(crate) fn disconnected(&mut self) {
        self.task_revision = self.task_revision.wrapping_add(1);
        self.connection_changed();
        self.gatt_phase = GattPhase::Disconnected;
        self.task = TaskPhase::Idle;
    }

    pub(crate) fn observe_link(&mut self, link: &Value) {
        let peer = link
            .get("addr")
            .and_then(Value::as_str)
            .map(|s| s.to_ascii_lowercase());
        let previous = match &self.gatt_phase {
            GattPhase::Connected { peer, .. } | GattPhase::Pairing { peer } => peer.as_deref(),
            GattPhase::Connecting { peer } => Some(peer.as_str()),
            _ => None,
        };
        if let (Some(before), Some(after)) = (previous, peer.as_deref()) {
            if !before.eq_ignore_ascii_case(after) {
                self.connection_changed();
            }
        }
        self.gatt_phase = GattPhase::Connected {
            peer,
            security: Security::from_link(link),
        };
        self.task = TaskPhase::Active(RemoteTask::Gatt);
    }

    pub(crate) fn task_label(&self, port: Option<&str>) -> Option<&'static str> {
        if self.port.as_deref() != port {
            return None;
        }
        match self.task {
            TaskPhase::Active(RemoteTask::Advertising) => Some("adv"),
            TaskPhase::Active(RemoteTask::Server) => Some("serve"),
            TaskPhase::Active(RemoteTask::Hid) => Some("hid"),
            _ => None,
        }
    }
}

static SESSION: Mutex<Session> = Mutex::new(Session::new());

pub(crate) fn tables() -> MutexGuard<'static, Session> {
    SESSION.lock().unwrap()
}
pub(crate) fn bind(port: Option<&str>) {
    if let Some(port) = port {
        tables().bind(port);
    }
}

pub(crate) struct TaskOperation {
    revision: u64,
    pending: Option<RemoteTask>,
}

impl TaskOperation {
    pub(crate) fn start(task: RemoteTask) -> Self {
        let mut session = tables();
        session.task_revision = session.task_revision.wrapping_add(1);
        if task == RemoteTask::Provisioning {
            session.identity = None;
            session.invalidate_device();
        } else {
            session.connection_changed();
        }
        session.gatt_phase = GattPhase::Unknown;
        session.task = TaskPhase::Starting(task);
        Self {
            revision: session.task_revision,
            pending: Some(task),
        }
    }
    pub(crate) fn complete(mut self, detached: bool) {
        let task = self.pending.take().unwrap();
        let mut session = tables();
        if session.task_revision == self.revision {
            session.task = if detached {
                TaskPhase::Active(task)
            } else {
                TaskPhase::Idle
            };
        }
    }
}

impl Drop for TaskOperation {
    fn drop(&mut self) {
        if let Some(task) = self.pending {
            let mut session = tables();
            if session.task_revision == self.revision {
                session.task = TaskPhase::Uncertain(task);
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn test_scope() -> MutexGuard<'static, ()> {
    static TESTS: Mutex<()> = Mutex::new(());
    TESTS.lock().unwrap_or_else(|error| error.into_inner())
}

/// An ACK confirms completion; leaving an operation early preserves uncertainty.
enum OperationKind {
    Connect,
    Pair,
    Disconnect,
}

pub(crate) struct GattOperation {
    generation: u64,
    pending: Option<OperationKind>,
}

impl GattOperation {
    pub(crate) fn connect(peer: &str) -> Self {
        let mut session = tables();
        session.task_revision = session.task_revision.wrapping_add(1);
        session.connection_changed();
        session.gatt_phase = GattPhase::Connecting {
            peer: peer.to_ascii_lowercase(),
        };
        session.task = TaskPhase::Starting(RemoteTask::Gatt);
        Self {
            generation: session.generation,
            pending: Some(OperationKind::Connect),
        }
    }
    pub(crate) fn pair() -> Self {
        let mut session = tables();
        session.task_revision = session.task_revision.wrapping_add(1);
        let peer = match &session.gatt_phase {
            GattPhase::Connected { peer, .. } => peer.clone(),
            _ => None,
        };
        session.gatt.invalidate();
        session.gatt_phase = GattPhase::Pairing { peer };
        session.task = TaskPhase::Starting(RemoteTask::Gatt);
        Self {
            generation: session.generation,
            pending: Some(OperationKind::Pair),
        }
    }
    pub(crate) fn disconnect() -> Self {
        let mut session = tables();
        session.task_revision = session.task_revision.wrapping_add(1);
        session.connection_changed();
        session.gatt_phase = GattPhase::Uncertain;
        session.task = TaskPhase::Starting(RemoteTask::Gatt);
        Self {
            generation: session.generation,
            pending: Some(OperationKind::Disconnect),
        }
    }
    pub(crate) fn acknowledged(mut self) {
        let pending = self.pending.take().unwrap();
        let mut session = tables();
        if session.generation == self.generation {
            let peer = match &session.gatt_phase {
                GattPhase::Connecting { peer } => Some(peer.clone()),
                GattPhase::Pairing { peer } => peer.clone(),
                _ => None,
            };
            session.gatt_phase = if matches!(pending, OperationKind::Disconnect) {
                GattPhase::Disconnected
            } else {
                GattPhase::Connected {
                    peer,
                    security: Security::default(),
                }
            };
            session.task = if matches!(pending, OperationKind::Disconnect) {
                TaskPhase::Idle
            } else {
                TaskPhase::Active(RemoteTask::Gatt)
            };
        }
    }
}

impl Drop for GattOperation {
    fn drop(&mut self) {
        if self.pending.is_some() {
            let mut session = tables();
            if session.generation == self.generation {
                session.gatt.invalidate();
                session.gatt_phase = GattPhase::Uncertain;
                session.task = TaskPhase::Uncertain(RemoteTask::Gatt);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_switches_invalidate_numbered_tables_but_keep_captured_artifacts() {
        let mut session = Session::new();
        session.bind("nano-a");
        session.ble.replace(Vec::new());
        session
            .files
            .replace(vec![serde_json::json!({"path":"remote1"})]);
        session.gatt.replace(Vec::new());
        session.ir.replace(Vec::new());
        let generation = session.generation;
        session.bind("nano-a");
        assert!(
            session.ble.is_loaded(),
            "an empty successful scan is still loaded"
        );
        session.bind("nano-b");
        assert!(!session.ble.is_loaded());
        assert!(!session.files.is_loaded());
        assert!(!session.gatt.is_loaded());
        assert!(session.ir.is_loaded());
        assert!(session.generation > generation);
    }

    #[test]
    fn another_peer_invalidates_handles_and_bonding_does_not_imply_authentication() {
        let mut session = Session::new();
        session.observe_link(&serde_json::json!({"addr":"AA", "encrypted":true, "bonded":true}));
        session.gatt.replace(Vec::new());
        session.observe_link(
            &serde_json::json!({"addr":"aa", "encrypted":true, "authenticated":false}),
        );
        assert!(session.gatt.is_loaded());
        session.observe_link(&serde_json::json!({"addr":"BB", "bonded":true}));
        assert!(!session.gatt.is_loaded());
        let GattPhase::Connected { security, .. } = session.gatt_phase else {
            panic!("connected");
        };
        assert_eq!(security.authenticated, None);
        assert_eq!(security.bonded, Some(true));
    }

    #[test]
    fn missing_ack_is_uncertain_and_ack_does_not_claim_authenticated_pairing() {
        let _scope = test_scope();
        bind(Some("gatt-transition-test"));
        let operation = GattOperation::connect("AA");
        assert!(matches!(tables().gatt_phase, GattPhase::Connecting { .. }));
        drop(operation);
        assert_eq!(tables().gatt_phase, GattPhase::Uncertain);
        GattOperation::connect("AA").acknowledged();
        tables().observe_link(&serde_json::json!({"addr":"aa", "encrypted":true, "bonded":true}));
        let operation = GattOperation::pair();
        assert!(matches!(tables().gatt_phase, GattPhase::Pairing { .. }));
        operation.acknowledged();
        let GattPhase::Connected { security, .. } = tables().gatt_phase.clone() else {
            panic!("connected");
        };
        assert_eq!(security.authenticated, None);
        GattOperation::disconnect().acknowledged();
        assert_eq!(tables().gatt_phase, GattPhase::Disconnected);
    }

    #[test]
    fn an_old_attempt_cannot_overwrite_a_new_device_session() {
        let _scope = test_scope();
        bind(Some("old-device"));
        let operation = GattOperation::connect("AA");
        bind(Some("new-device"));
        drop(operation);
        assert_eq!(tables().gatt_phase, GattPhase::Unknown);
        assert!(!tables().identity_checked());
    }

    #[test]
    fn provisioning_invalidates_device_tables_and_only_completion_detaches_the_task() {
        let _scope = test_scope();
        bind(Some("provisioning-test"));
        tables()
            .files
            .replace(vec![serde_json::json!({"path":"before-flash"})]);
        let operation = TaskOperation::start(RemoteTask::Provisioning);
        assert!(!tables().files.is_loaded());
        drop(operation);
        assert_eq!(
            tables().task,
            TaskPhase::Uncertain(RemoteTask::Provisioning)
        );
        TaskOperation::start(RemoteTask::Advertising).complete(true);
        assert_eq!(tables().task_label(Some("provisioning-test")), Some("adv"));
        assert_eq!(tables().task_label(Some("other-device")), None);
        TaskOperation::start(RemoteTask::BleScan).complete(false);
        assert_eq!(tables().task, TaskPhase::Idle);
    }

    #[test]
    fn automatic_selection_resolves_the_pending_task_but_switching_owners_cancels_it() {
        let _scope = test_scope();
        let previous = std::mem::replace(&mut *tables(), Session::new());
        let operation = TaskOperation::start(RemoteTask::Advertising);
        bind(Some("automatically-selected-nano"));
        operation.complete(true);
        assert_eq!(
            tables().task_label(Some("automatically-selected-nano")),
            Some("adv")
        );
        let operation = TaskOperation::start(RemoteTask::Wifi);
        bind(Some("replacement-owner"));
        drop(operation);
        assert_eq!(tables().task, TaskPhase::Unknown);
        *tables() = previous;
    }
}
