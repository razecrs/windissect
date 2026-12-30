//! Subtle, non-interactive falling snow overlay for Winter Elytra mode.
//!
//! Uses a single click-through GPUI `canvas` painting soft rounded quads in normalized
//! coordinates so window resizing stays seamless. Flake colour adapts automatically to
//! dark and light palettes, and the animation task is dropped completely when disabled.

use std::time::{Duration, Instant};

use gpui_kit::*;

use crate::theme::pal;

/// ~28 FPS keeps the drift silky without taxing idle CPU/GPU.
pub const FRAME_INTERVAL: Duration = Duration::from_millis(36);

const FLAKE_COUNT: usize = 42;
/// Clamp delta time so waking from sleep/minimize never teleports flakes.
const MAX_DT: f32 = 0.1;

#[derive(Clone, Copy, Debug)]
struct Flake {
    /// Horizontal base position in [0, 1).
    x: f32,
    /// Vertical position in [0, 1).
    y: f32,
    /// Visual radius in pixels.
    radius: f32,
    /// Downward speed in window-heights per second.
    speed: f32,
    /// Horizontal drift amplitude in window-widths.
    sway_amp: f32,
    /// Sinusoidal sway frequency in radians per second.
    sway_freq: f32,
    /// Phase offset in radians.
    phase: f32,
    /// Opacity multiplier in [0, 1].
    alpha: f32,
}

/// Pure simulation state for the falling snow overlay.
pub struct Snow {
    flakes: Vec<Flake>,
    elapsed: f32,
    last_tick: Instant,
}

impl Snow {
    pub fn new() -> Self {
        let mut seed: u32 = 0x5EED_C0DE;
        let mut next = || -> f32 {
            // xorshift32 -> [0, 1)
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            (seed & 0x00FF_FFFF) as f32 / 16_777_216.0
        };

        let flakes = (0..FLAKE_COUNT)
            .map(|_| {
                let depth = next(); // 0 = far, 1 = near
                Flake {
                    x: next(),
                    y: next(),
                    radius: 1.1 + depth * 1.7,
                    speed: 0.022 + depth * 0.044,
                    sway_amp: 0.004 + next() * 0.011,
                    sway_freq: 0.45 + next() * 0.85,
                    phase: next() * std::f32::consts::TAU,
                    alpha: 0.35 + depth * 0.65,
                }
            })
            .collect();

        Self {
            flakes,
            elapsed: 0.0,
            last_tick: Instant::now(),
        }
    }

    /// Reset the clock when snow is toggled back on so the first frame doesn't jump.
    pub fn resume(&mut self) {
        self.last_tick = Instant::now();
    }

    /// Advance particle positions using real elapsed time.
    pub fn tick(&mut self) {
        let now = Instant::now();
        let dt = now.duration_since(self.last_tick).as_secs_f32().min(MAX_DT);
        self.last_tick = now;
        self.step(dt);
    }

    fn step(&mut self, dt: f32) {
        self.elapsed += dt;
        for flake in &mut self.flakes {
            flake.y += flake.speed * dt;
            if flake.y > 1.04 {
                flake.y -= 1.08;
            }
        }
    }

    /// Snapshot of particle descriptors for painting without borrowing `&mut self`.
    pub fn render(&self) -> impl IntoElement {
        let dark = pal().dark;
        let flakes = self.flakes.clone();
        let elapsed = self.elapsed;

        // Non-interactive layer: no id, no handlers, no focus, no hitbox.
        div().absolute().inset_0().overflow_hidden().child(
            canvas(
                move |_bounds, _window, _cx| {},
                move |bounds, (), window, _cx| {
                    let w = f32::from(bounds.size.width);
                    let h = f32::from(bounds.size.height);
                    if w <= 1.0 || h <= 1.0 {
                        return;
                    }
                    let ox = f32::from(bounds.origin.x);
                    let oy = f32::from(bounds.origin.y);

                    // Soft icy white on dark themes; cool slate-blue tint on light themes.
                    let (base_rgb, max_alpha) = if dark {
                        (0xeaf2ffu32, 0.36_f32)
                    } else {
                        (0x5273a8u32, 0.28_f32)
                    };

                    for flake in &flakes {
                        let sway = (elapsed * flake.sway_freq + flake.phase).sin() * flake.sway_amp;
                        let cx = ox + (flake.x + sway).rem_euclid(1.0) * w;
                        let cy = oy + flake.y * h;
                        let r = flake.radius;
                        let a = (flake.alpha * max_alpha).clamp(0.0, 1.0);
                        let color = rgba((base_rgb << 8) | (a * 255.0).round() as u32);
                        let rect = Bounds {
                            origin: point(px(cx - r), px(cy - r)),
                            size: size(px(r * 2.0), px(r * 2.0)),
                        };
                        window.paint_quad(fill(rect, color).corner_radii(px(r)));
                    }
                },
            )
            .size_full(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{FLAKE_COUNT, Snow};

    #[test]
    fn snow_advances_and_wraps_cleanly() {
        let mut snow = Snow::new();
        assert_eq!(snow.flakes.len(), FLAKE_COUNT);
        let first_y = snow.flakes[0].y;
        snow.step(0.5);
        assert!(snow.elapsed >= 0.5);
        assert_ne!(snow.flakes[0].y, first_y);
        for _ in 0..200 {
            snow.step(0.1);
            for flake in &snow.flakes {
                assert!(
                    flake.y >= -0.05 && flake.y <= 1.05,
                    "y out of range: {}",
                    flake.y
                );
            }
        }
    }
}
