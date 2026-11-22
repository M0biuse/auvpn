//! Service-side dispatch boundary. Policy and peer evidence are not IPC fields.
use crate::{guard_controller::{Controller, PeerEvidence, State, Store},
    guard_policy::Policy, guard_protocol::{Operation, Request, FRAME_SIZE}};

// Status reply: AUGR/version/code/operation/state, generation, sequence, reserved.
// code 0 = success, 1 = unavailable, 2 = refused/uncertain; state 0 = unknown,
// 1 = Released, 2 = Sealed. Health is never inferred from the SCM running state.
pub fn dispatch<S: Store>(controller: &mut Controller<S>, peer: &PeerEvidence,
    policy: &Policy, request: Request) -> [u8; FRAME_SIZE] {
    let authorized = peer.local && peer.token_verified && peer.image_verified
        && peer.protected_install && peer.owner_matches && peer.process_alive;
    if !authorized { return reply(request, 2, 0, 0); }
    let result = match request.operation {
        Operation::Status => Ok(()),
        Operation::Arm => controller.arm(peer, request.generation, policy),
        Operation::Release => controller.release(peer, request.generation),
    };
    let (snapshot, healthy) = controller.status();
    if !healthy { return reply(request, 2, 0, 0); }
    reply(request, if result.is_ok() { 0 } else { 2 },
        match snapshot.state { State::Released => 1, State::Sealed => 2 }, snapshot.generation)
}
fn reply(request: Request, code: u8, state: u8, generation: u64) -> [u8; FRAME_SIZE] {
    let mut bytes = [0; FRAME_SIZE];
    bytes[..4].copy_from_slice(b"AUGR"); bytes[4] = 1; bytes[5] = code;
    bytes[6] = match request.operation { Operation::Status => 0, Operation::Arm => 1, Operation::Release => 2 };
    bytes[7] = state; bytes[8..16].copy_from_slice(&generation.to_le_bytes());
    bytes[16..24].copy_from_slice(&request.sequence.to_le_bytes()); bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard_controller::Snapshot;
    struct Mock { snapshot: Snapshot, fail: bool }
    impl Store for Mock {
        fn inspect_owned(&mut self) -> Result<Snapshot, &'static str> { Ok(self.snapshot.clone()) }
        fn replace_owned(&mut self, _: u64, next: &Snapshot) -> Result<(), &'static str> {
            if self.fail { Err("unknown commit") } else { self.snapshot = next.clone(); Ok(()) }
        }
    }
    #[test]
    fn dispatch_requires_service_evidence_and_hides_uncertain_state() {
        let store = Mock { snapshot: Snapshot { generation: 9, state: State::Sealed,
            filters: vec![crate::guard_policy::Filter { layer: crate::guard_policy::Layer::ConnectV4,
                priority: 1, action: crate::guard_policy::Action::Block }] }, fail: true };
        let mut c = Controller::recover(store).unwrap();
        let mut peer = PeerEvidence { local: true, token_verified: true, image_verified: false,
            protected_install: true, owner_matches: true, process_alive: true };
        let policy = Policy { core_identity: [0; 32], endpoints: vec![] };
        let request = Request { operation: Operation::Release, generation: 9, sequence: 1 };
        let denied = dispatch(&mut c, &peer, &policy, request);
        assert_eq!(&denied[5..6], &[2]); assert_eq!(denied[7], 0);
        assert!(c.status().1); assert_eq!(c.status().0.generation, 9);
        peer.image_verified = true;
        let failed = dispatch(&mut c, &peer, &policy, request);
        assert_eq!(failed[5], 2); assert_eq!(&failed[7..16], &[0; 9]);
        let status = dispatch(&mut c, &peer, &policy, Request { operation: Operation::Status, ..request });
        assert_eq!(status[5], 2); assert_eq!(status[7], 0);
    }
}
