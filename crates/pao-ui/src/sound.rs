//! Short UI sounds, synthesized in code (no audio files).
use rodio::{OutputStream, OutputStreamHandle, buffer::SamplesBuffer};

#[derive(Clone, Copy)]
pub enum Sfx { Tick, Send, Ok, Deny, Error, Unlock }

const RATE: u32 = 44_100;

pub struct Sound {
    /// `None` when there is no audio device; the app then runs silently.
    out: Option<(OutputStream, OutputStreamHandle)>,
    pub muted: bool,
}

/// Notes as (frequency in Hz, start in seconds, length in seconds).
fn notes(sfx: Sfx) -> &'static [(f32, f32, f32)] {
    match sfx {
        Sfx::Tick => &[(1500., 0., 0.035)],
        Sfx::Send => &[(520., 0., 0.07), (880., 0.05, 0.11)],
        Sfx::Ok => &[(660., 0., 0.10), (990., 0.08, 0.18)],
        Sfx::Deny => &[(440., 0., 0.09), (300., 0.07, 0.14)],
        Sfx::Error => &[(180., 0., 0.12), (150., 0.13, 0.18)],
        Sfx::Unlock => &[(392., 0., 0.30), (587., 0.09, 0.32), (784., 0.18, 0.45)],
    }
}

fn render(sfx: Sfx) -> Vec<f32> {
    let end = notes(sfx).iter().map(|&(_, s, l)| s + l).fold(0., f32::max);
    let mut buf = vec![0.0f32; (end * RATE as f32) as usize + 1];
    for &(freq, start, len) in notes(sfx) {
        let first = (start * RATE as f32) as usize;
        for i in 0..(len * RATE as f32) as usize {
            let t = i as f32 / RATE as f32;
            // 4 ms attack, then a fade that reaches zero at the end (no clicks).
            let env = (t / 0.004).min(1.) * (1. - t / len).powi(3);
            if let Some(s) = buf.get_mut(first + i) {
                *s += (t * freq * std::f32::consts::TAU).sin() * env * 0.14;
            }
        }
    }
    buf
}

impl Sound {
    pub fn new() -> Self {
        Self { out: OutputStream::try_default().ok(), muted: false }
    }

    pub fn play(&self, sfx: Sfx) {
        if self.muted { return; }
        if let Some((_, handle)) = &self.out {
            // A failed beep is not worth interrupting the user.
            let _ = handle.play_raw(SamplesBuffer::new(1, RATE, render(sfx)));
        }
    }
}
