//! Fixed-size control frames; no executable paths, commands or arbitrary filters.
//! Future transport: local named pipe, explicit owner-logon SID DACL with individual
//! read/write rights (not GENERIC_WRITE), SYSTEM/service SID server rights,
//! PIPE_REJECT_REMOTE_CLIENTS and FILE_FLAG_FIRST_PIPE_INSTANCE. Authenticate every
//! message via checked impersonation/token and held process/image handles; revert
//! before privileged work. Client must authenticate the service process as well.
use std::io::Read;

pub const FRAME_SIZE: usize = 32;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation { Status, Arm, Release }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request { pub operation: Operation, pub generation: u64, pub sequence: u64 }
impl Request {
    pub fn encode(self) -> [u8; FRAME_SIZE] {
        let mut bytes = [0; FRAME_SIZE];
        bytes[..4].copy_from_slice(b"AUG1"); bytes[4] = 1;
        bytes[5] = match self.operation { Operation::Status => 0, Operation::Arm => 1, Operation::Release => 2 };
        bytes[8..16].copy_from_slice(&self.generation.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.sequence.to_le_bytes()); bytes
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != FRAME_SIZE || &bytes[..4] != b"AUG1" || bytes[4] != 1
            || bytes[6..8] != [0; 2] || bytes[24..] != [0; 8] { return Err("invalid frame"); }
        let operation = match bytes[5] { 0 => Operation::Status, 1 => Operation::Arm,
            2 => Operation::Release, _ => return Err("unknown operation") };
        Ok(Self { operation, generation: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            sequence: u64::from_le_bytes(bytes[16..24].try_into().unwrap()) })
    }
}
#[derive(Default)]
pub struct Session { sequence: u64 }
impl Session {
    // Transport must enforce deadlines and disconnect on partial/oversized messages.
    pub fn read(&mut self, input: &mut impl Read) -> Result<Request, &'static str> {
        let mut frame = [0; FRAME_SIZE];
        input.read_exact(&mut frame).map_err(|_| "incomplete frame")?;
        let request = Request::decode(&frame)?;
        let expected = self.sequence.checked_add(1).ok_or("sequence exhausted")?;
        if request.sequence != expected { return Err("replayed or unordered request"); }
        self.sequence = expected;
        Ok(request)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_bounded_frames() {
        for operation in [Operation::Status, Operation::Arm, Operation::Release] {
            let request = Request { operation, generation: 42, sequence: 1 };
            let frame = request.encode(); assert_eq!(Request::decode(&frame).unwrap(), request);
            for index in [0, 4, 5, 6, 7, 24, 31] {
                let mut invalid = frame; invalid[index] = 255; assert!(Request::decode(&invalid).is_err());
            }
            assert!(Request::decode(&frame[..31]).is_err());
            assert!(Request::decode(&[0; 33]).is_err());
        }
    }
    #[test]
    fn rejects_replay_gaps_and_truncation() {
        let request = Request { operation: Operation::Release, generation: 0, sequence: 1 };
        let frame = request.encode(); let mut session = Session::default();
        assert!(session.read(&mut &frame[..]).is_ok());
        assert!(session.read(&mut &frame[..]).is_err());
        let gap = Request { sequence: 3, ..request }.encode();
        assert!(session.read(&mut &gap[..]).is_err());
        let next = Request { sequence: 2, ..request }.encode();
        assert!(session.read(&mut &next[..31]).is_err());
        assert!(session.read(&mut &next[..]).is_ok());
    }
}
