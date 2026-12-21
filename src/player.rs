//! Embedded camera stream playback through an `ffmpeg` child process.
//!
//! ffmpeg transcodes the RTSP stream into a sequence of MJPEG frames; JPEG
//! bytes are split by SOI/EOI markers, decoded into RGBA and sent to the UI.

use image::ImageFormat;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone)]
pub struct RgbaFrame {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

#[derive(Debug)]
pub enum PlayerEvent {
    Frame(RgbaFrame),
    Error(String),
    Ended,
}

pub fn ffmpeg_available() -> bool {
    Command::new("ffmpeg")
        .arg("-version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Builds ffmpeg arguments for low-latency RTSP/HTTP MJPEG -> MJPEG on stdout.
pub fn ffmpeg_args(url: &str) -> Vec<String> {
    let mut args = vec![
        "-hide_banner".to_string(),
        "-loglevel".to_string(),
        "error".to_string(),
    ];
    if url.starts_with("rtsp://") || url.starts_with("rtsps://") {
        args.push("-rtsp_transport".to_string());
        args.push("tcp".to_string());
    }
    args.extend([
        "-rw_timeout".to_string(),
        "5000000".to_string(),
        "-i".to_string(),
        url.to_string(),
        "-an".to_string(),
        "-vf".to_string(),
        "fps=5,scale=640:-2".to_string(),
        "-f".to_string(),
        "image2pipe".to_string(),
        "-vcodec".to_string(),
        "mjpeg".to_string(),
        "-q:v".to_string(),
        "5".to_string(),
        "-".to_string(),
    ]);
    args
}

/// Splits a byte stream into JPEG frames (SOI FFD8 ... EOI FFD9).
#[derive(Default)]
pub struct MjpegExtractor {
    buf: Vec<u8>,
}

impl MjpegExtractor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(data);
        let mut frames = Vec::new();
        loop {
            let start = find_marker(&self.buf, 0, [0xFF, 0xD8]);
            let Some(start) = start else {
                // Keep at most 1 byte in case an SOI spans chunk boundaries.
                if self.buf.len() > 1 {
                    let keep = self.buf.split_off(self.buf.len() - 1);
                    self.buf = keep;
                }
                break;
            };
            if start > 0 {
                self.buf.drain(..start);
            }
            let Some(end) = find_marker(&self.buf, 2, [0xFF, 0xD9]) else {
                if self.buf.len() > 8 * 1024 * 1024 {
                    self.buf.clear();
                }
                break;
            };
            let frame = self.buf[..end + 2].to_vec();
            self.buf.drain(..end + 2);
            frames.push(frame);
        }
        frames
    }
}

fn find_marker(buf: &[u8], from: usize, marker: [u8; 2]) -> Option<usize> {
    if buf.len() < 2 || from >= buf.len() {
        return None;
    }
    (from..buf.len() - 1).find(|&i| buf[i] == marker[0] && buf[i + 1] == marker[1])
}

pub struct EmbeddedPlayer {
    stop: Arc<AtomicBool>,
    pub frames: Receiver<PlayerEvent>,
    child: Arc<Mutex<Option<Child>>>,
}

impl EmbeddedPlayer {
    pub fn start(url: &str) -> Result<Self, String> {
        let child = Command::new("ffmpeg")
            .args(ffmpeg_args(url))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start ffmpeg: {e}"))?;
        let child = Arc::new(Mutex::new(Some(child)));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let thread_child = Arc::clone(&child);
        let thread_stop = Arc::clone(&stop);
        thread::Builder::new()
            .name("nesca-player".to_string())
            .spawn(move || {
                let stdout = {
                    let mut guard = thread_child.lock().unwrap();
                    guard.as_mut().and_then(|c| c.stdout.take())
                };
                let Some(mut stdout) = stdout else {
                    let _ = tx.send(PlayerEvent::Error("ffmpeg stdout unavailable".to_string()));
                    return;
                };
                let mut extractor = MjpegExtractor::new();
                let mut buf = [0u8; 8192];
                loop {
                    if thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    match stdout.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            for frame in extractor.push(&buf[..n]) {
                                match crate::image_decode::decode_image_limited(&frame, Some(ImageFormat::Jpeg)) {
                                    Ok(img) => {
                                        let rgba = img.to_rgba8();
                                        let (width, height) = rgba.dimensions();
                                        let event = PlayerEvent::Frame(RgbaFrame {
                                            width: width as usize,
                                            height: height as usize,
                                            pixels: rgba.into_raw(),
                                        });
                                        if tx.send(event).is_err() {
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        let _ = tx.send(PlayerEvent::Error(format!("jpeg decode failed: {e}")));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            if !matches!(e.kind(), std::io::ErrorKind::Interrupted) {
                                let _ = tx.send(PlayerEvent::Error(format!("ffmpeg read error: {e}")));
                                break;
                            }
                        }
                    }
                }
                if let Some(child) = thread_child.lock().unwrap().as_mut() {
                    let _ = child.kill();
                }
                let _ = tx.send(PlayerEvent::Ended);
            })
            .map_err(|e| format!("cannot spawn player thread: {e}"))?;
        Ok(Self { stop, frames: rx, child })
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(child) = self.child.lock().unwrap().as_mut() {
            let _ = child.kill();
        }
    }
}

impl Drop for EmbeddedPlayer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_multiple_frames_from_chunked_stream() {
        let frame1 = vec![0xFF, 0xD8, 1, 2, 3, 0xFF, 0xD9];
        let frame2 = vec![0xFF, 0xD8, 9, 8, 0xFF, 0xD9];
        let mut stream = Vec::new();
        stream.extend_from_slice(&[0, 0, 7]);
        stream.extend_from_slice(&frame1);
        stream.extend_from_slice(&frame2);
        let mut ex = MjpegExtractor::new();
        let frames = ex.push(&stream);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0], frame1);
        assert_eq!(frames[1], frame2);

        // Chunk boundary in the middle of SOI and EOI markers.
        let mut ex = MjpegExtractor::new();
        assert!(ex.push(&[0xFF]).is_empty());
        assert!(ex.push(&[0xD8, 5]).is_empty());
        assert!(ex.push(&[0xFF]).is_empty());
        let out = ex.push(&[0xD9]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], vec![0xFF, 0xD8, 5, 0xFF, 0xD9]);
    }

    #[test]
    fn ffmpeg_args_contain_url_and_mjpeg_pipe() {
        let args = ffmpeg_args("rtsp://[::1]:554/live");
        assert!(args.contains(&"-rtsp_transport".to_string()));
        assert!(args.contains(&"rtsp://[::1]:554/live".to_string()));
        assert!(args.contains(&"mjpeg".to_string()));
        assert_eq!(args.last().unwrap(), "-");
        let http_args = ffmpeg_args("http://10.0.0.5:80/videostream.cgi?user=admin&pwd=");
        assert!(!http_args.contains(&"-rtsp_transport".to_string()));
        assert!(http_args.iter().any(|a| a.contains("videostream.cgi")));
    }
}
