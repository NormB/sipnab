// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The shared blocks that the readers of a capture file copy frames into.

use bytes::{Bytes, BytesMut};

/// Cuts frames from shared blocks instead of allocating each one, so the
/// allocation and its free amortize across every frame of a block.
///
/// A block stays in memory until the last frame cut from it is dropped, and a
/// call keeps its SIP messages for as long as sipnab holds the call. One
/// message among 270 frames of audio kept all of them. So frames that end a
/// line of text, as a SIP message does, have a block of their own. The last
/// byte is only a guess at what a frame holds: a wrong one puts a frame beside
/// others of the wrong kind and changes nothing that is read from it.
pub(crate) struct FrameBlocks {
    /// For frames that end with a line feed.
    text: BytesMut,
    /// For all others.
    other: BytesMut,
}

impl FrameBlocks {
    /// 64 KiB deliberately, not larger: an oversized block keeps a whole span
    /// resident because one frame in it is still being processed.
    const BLOCK: usize = 64 * 1024;

    /// Two empty blocks. Neither takes memory before its first frame.
    pub(crate) fn new() -> Self {
        Self {
            text: BytesMut::new(),
            other: BytesMut::new(),
        }
    }

    /// A copy of `frame`, cut from the block of its kind.
    pub(crate) fn copy(&mut self, frame: &[u8]) -> Bytes {
        let block = if frame.last() == Some(&b'\n') {
            &mut self.text
        } else {
            &mut self.other
        };
        // A frame larger than what is left starts a new block; one larger than
        // a block gets its own exact-sized one, so a jumbo frame does not force
        // every later frame into a bigger block.
        if block.capacity() < frame.len() {
            *block = BytesMut::with_capacity(Self::BLOCK.max(frame.len()));
        }
        block.extend_from_slice(frame);
        block.split_to(frame.len()).freeze()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether `b` was cut right behind `a`.
    fn adjoin(a: &Bytes, b: &Bytes) -> bool {
        a.as_ptr() as usize + a.len() == b.as_ptr() as usize
    }

    /// Text frames follow each other in one block, whatever comes between
    /// them, so keeping them keeps no other frame.
    #[test]
    fn text_frames_share_no_block_with_the_others() {
        let mut blocks = FrameBlocks::new();
        let sip = blocks.copy(b"BYE sip:b SIP/2.0\r\n\r\n");
        let audio = blocks.copy(&[0x80; 214]);
        let more_audio = blocks.copy(&[0x81; 214]);
        let more_sip = blocks.copy(b"SIP/2.0 200 OK\r\n\r\n");
        assert!(adjoin(&sip, &more_sip), "the messages sit side by side");
        assert!(adjoin(&audio, &more_audio), "and so does the audio");
        assert_eq!(&sip[..], b"BYE sip:b SIP/2.0\r\n\r\n", "first message");
        assert_eq!(&more_sip[..], b"SIP/2.0 200 OK\r\n\r\n", "second message");
        assert_eq!(&more_audio[..], [0x81; 214], "second audio frame");
    }

    /// Empty frames, frames of a block's size and larger ones come back whole,
    /// and so does a frame that no longer fits.
    #[test]
    fn frames_of_any_size_come_back_whole() {
        let mut blocks = FrameBlocks::new();
        for len in [
            0,
            1,
            FrameBlocks::BLOCK - 10,
            11,
            FrameBlocks::BLOCK,
            70_000,
            3,
        ] {
            for last in *b"\nx" {
                let mut frame: Vec<u8> = (0..len).map(|i| i as u8).collect();
                if let Some(end) = frame.last_mut() {
                    *end = last;
                }
                assert_eq!(blocks.copy(&frame), frame, "{len} bytes");
            }
        }
    }
}
