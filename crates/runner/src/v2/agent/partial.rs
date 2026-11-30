//! The answer block a session's harness is writing now (`AgentPartial`): the harness's text
//! deltas added up, live only, never a transcript entry. A read the Core waits on ends for it at
//! most every `PARTIAL_EVERY_MS` (and at the end of that gap for the last piece, so nothing new
//! waits longer); the entry that closes the block clears it.

use std::time::Duration;

use ainkrad_proto::redact::Redactor;
use ainkrad_proto::v2::{AgentPartial, MAX_PARTIAL_BYTES, PARTIAL_EVERY_MS};
use tokio::time::Instant;

pub(super) const EVERY: Duration = Duration::from_millis(PARTIAL_EVERY_MS);

#[derive(Default)]
pub(super) struct Partial {
    /// Changes each time what the Core would be shown changes.
    rev: u64,
    block: Option<Block>,
    /// When a read last answered with it.
    shown: Option<Instant>,
}

struct Block {
    seq: u64,
    thinking: bool,
    text: String,
    cut: bool,
}

/// `text` up to and with its last whitespace: a word (a secret) still being written is held back.
fn visible(text: &str) -> &str {
    text.trim_end_matches(|c: char| !c.is_whitespace())
}

impl Partial {
    /// Adds the harness's `piece`; one of the other kind (text after reasoning) begins a new block,
    /// whose entry will be at `next_seq` or later.
    pub fn add(&mut self, thinking: bool, piece: &str, next_seq: u64) {
        let b = match &mut self.block {
            Some(b) if b.thinking == thinking => b,
            slot => slot.insert(Block {
                seq: next_seq,
                thinking,
                text: String::new(),
                cut: false,
            }),
        };
        if b.cut {
            return;
        }
        let before = visible(&b.text).len();
        let room = MAX_PARTIAL_BYTES - b.text.len();
        if piece.len() > room {
            b.text.push_str(&piece[..piece.floor_char_boundary(room)]);
            b.cut = true;
        } else {
            b.text.push_str(piece);
        }
        if visible(&b.text).len() != before || b.cut {
            self.rev += 1;
        }
    }

    /// A transcript entry of `kind` was kept: the block's own entry, or the turn's end, clears it.
    pub fn kept(&mut self, kind: Option<&str>) {
        if matches!(
            kind,
            Some("assistant_text" | "thinking" | "turn_ended" | "exited" | "ended" | "interrupted")
        ) {
            self.block = None;
        }
    }

    /// What the Core is shown: redacted, up to the last whitespace; none while that is empty.
    pub fn view(&self, redactor: &Redactor) -> Option<AgentPartial> {
        let b = self.block.as_ref()?;
        let text = visible(&b.text);
        (!text.is_empty()).then(|| AgentPartial {
            rev: self.rev,
            seq: b.seq,
            thinking: b.thinking,
            text: redactor.text(text),
            cut: b.cut,
        })
    }

    /// When a read waiting with the Core's `partial_after` answers for the partial: `now` (the
    /// read's own clock reading, so a first partial is due at once and not a moment after the read
    /// looked), or when the gap since the last such answer is over; `None` when the Core does not
    /// listen or has it.
    pub fn due(&self, after: Option<u64>, now: Instant) -> Option<Instant> {
        let b = self.block.as_ref()?;
        if after? == self.rev || visible(&b.text).is_empty() {
            return None;
        }
        Some(self.shown.map_or(now, |t| t + EVERY))
    }

    /// A read answered with it.
    pub fn shown(&mut self) {
        self.shown = Some(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_new_piece_is_due_at_most_every_gap_and_its_word_waits_for_whitespace() {
        let mut p = Partial::default();
        let r = Redactor::new();
        assert_eq!(p.due(Some(0), Instant::now()), None, "nothing written");
        p.add(false, "Hel", 4);
        assert_eq!(p.view(&r), None, "no whole word yet");
        assert_eq!(p.due(Some(0), Instant::now()), None);
        p.add(false, "lo wor", 4);
        let v = p.view(&r).unwrap();
        assert_eq!((v.seq, v.text.as_str(), v.thinking), (4, "Hello ", false));
        // The Core does not listen: never due.
        assert_eq!(p.due(None, Instant::now()), None);
        let now = Instant::now();
        assert_eq!(
            p.due(Some(0), Instant::now()),
            Some(now),
            "first one at once"
        );
        p.shown();
        assert_eq!(p.due(Some(v.rev), Instant::now()), None, "the Core has it");
        p.add(false, "ld ", 4);
        assert_eq!(
            p.due(Some(v.rev), Instant::now()),
            Some(now + EVERY),
            "the next after the gap"
        );
        tokio::time::advance(EVERY).await;
        assert_eq!(p.view(&r).unwrap().text, "Hello world ");
        // Its entry clears it.
        p.kept(Some("usage_so_far"));
        assert!(p.view(&r).is_some());
        p.kept(Some("assistant_text"));
        assert_eq!(p.view(&r), None);
        assert_eq!(p.due(Some(0), Instant::now()), None);
    }

    #[test]
    fn a_new_kind_begins_a_block_and_a_long_one_stops_growing() {
        let mut p = Partial::default();
        let r = Redactor::new();
        p.add(true, "think ", 2);
        p.add(false, "answer ", 3);
        let v = p.view(&r).unwrap();
        assert_eq!((v.seq, v.text.as_str(), v.thinking), (3, "answer ", false));
        p.add(false, &"é ".repeat(MAX_PARTIAL_BYTES), 3);
        let v = p.view(&r).unwrap();
        assert!(v.cut && v.text.len() <= MAX_PARTIAL_BYTES);
        let rev = v.rev;
        p.add(false, "more ", 3);
        assert_eq!(
            p.view(&r).unwrap().rev,
            rev,
            "a cut block no longer changes"
        );
    }

    #[test]
    fn a_known_secret_is_redacted_and_one_being_written_is_held_back() {
        let mut p = Partial::default();
        let mut r = Redactor::new();
        r.known("TOKEN", "s3cr3t-value-123");
        p.add(false, "key s3cr3t-val", 1);
        assert_eq!(p.view(&r).unwrap().text, "key ");
        p.add(false, "ue-123 ok", 1);
        let text = p.view(&r).unwrap().text;
        assert!(
            !text.contains("s3cr3t") && text.contains("[redacted:TOKEN]"),
            "{text}"
        );
    }
}
