//! Embedded camera stream playback.
//!
//! HTTP(S) MJPEG streams and snapshots are fetched natively in Rust (no ffmpeg
//! needed); RTSP streams are transcoded through an `ffmpeg` child process.
//! JPEG bytes are split by SOI/EOI markers, decoded into RGBA and sent to the UI.

use crate::net::{self, NetConfig};
use base64::Engine as _;
use image::ImageFormat;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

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

struct HttpUrlParts {
    host: String,
    port: u16,
    path: String,
    use_tls: bool,
    authorization: Option<String>,
}

fn parse_http_url(url: &str) -> Option<HttpUrlParts> {
    let (rest, use_tls, default_port) = if let Some(rest) = url.strip_prefix("http://") {
        (rest, false, 80u16)
    } else if let Some(rest) = url.strip_prefix("https://") {
        (rest, true, 443u16)
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (auth_part, hostport) = match authority.rsplit_once('@') {
        Some((auth, hostport)) => (Some(auth), hostport),
        None => (None, authority),
    };
    let (host, port) = if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        let host = hostport[1..end].to_string();
        let after = &hostport[end + 1..];
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        (host, port)
    } else {
        match hostport.rsplit_once(':') {
            Some((host, port)) if port.parse::<u16>().is_ok() => {
                (host.to_string(), port.parse().ok()?)
            }
            _ => (hostport.to_string(), default_port),
        }
    };
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let authorization = auth_part.map(|auth| {
        let creds = if auth.contains(':') {
            auth.to_string()
        } else {
            format!("{auth}:")
        };
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(creds)
        )
    });
    Some(HttpUrlParts {
        host,
        port,
        path,
        use_tls,
        authorization,
    })
}

fn decode_jpeg_frame(frame: &[u8]) -> Result<RgbaFrame, String> {
    let img = crate::image_decode::decode_image_limited(frame, Some(ImageFormat::Jpeg))?;
    let rgba = img.to_rgba8();
    let (width, height) = rgba.dimensions();
    Ok(RgbaFrame {
        width: width as usize,
        height: height as usize,
        pixels: rgba.into_raw(),
    })
}

fn pump_mjpeg(
    mut stream: net::HttpBodyStream,
    stop: &AtomicBool,
    tx: &Sender<PlayerEvent>,
    last_sent: &mut Instant,
) -> Result<(), String> {
    let mut extractor = MjpegExtractor::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        match stream.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                for frame in extractor.push(&buf[..n]) {
                    if stop.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                    if last_sent.elapsed() < Duration::from_millis(70) {
                        continue;
                    }
                    let rgba = decode_jpeg_frame(&frame)?;
                    if tx.send(PlayerEvent::Frame(rgba)).is_err() {
                        return Ok(());
                    }
                    *last_sent = Instant::now();
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn read_snapshot_frame(
    mut stream: net::HttpBodyStream,
    stop: &AtomicBool,
) -> Result<RgbaFrame, String> {
    let mut extractor = MjpegExtractor::new();
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err("stopped".to_string());
        }
        match stream.read(&mut buf) {
            Ok(0) => return Err("HTTP snapshot ended without JPEG data".to_string()),
            Ok(n) => {
                total += n;
                if total > 16 * 1024 * 1024 {
                    return Err("HTTP snapshot exceeds 16 MiB limit".to_string());
                }
                if let Some(frame) = extractor.push(&buf[..n]).into_iter().next() {
                    return decode_jpeg_frame(&frame);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
}

pub struct EmbeddedPlayer {
    stop: Arc<AtomicBool>,
    pub frames: Receiver<PlayerEvent>,
    child: Arc<Mutex<Option<Child>>>,
}

impl EmbeddedPlayer {
    pub fn start(url: &str) -> Result<Self, String> {
        if url.starts_with("http://") || url.starts_with("https://") {
            return Self::start_native_http(url);
        }
        let child = Command::new("ffmpeg")
            .args(ffmpeg_args(url))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    "ffmpeg not found; RTSP playback needs ffmpeg in PATH (select an HTTP MJPEG candidate to play without ffmpeg)".to_string()
                } else {
                    format!("cannot start ffmpeg: {e}")
                }
            })?;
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

    fn start_native_http(url: &str) -> Result<Self, String> {
        let parsed = parse_http_url(url).ok_or_else(|| format!("invalid HTTP stream URL: {url}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let thread_stop = Arc::clone(&stop);
        thread::Builder::new()
            .name("nesca-http-player".to_string())
            .spawn(move || {
                let cfg = NetConfig {
                    timeout: Duration::from_secs(5),
                    proxy: None,
                    max_response: net::MAX_RESPONSE_SIZE,
                    tls_verify: false,
                };
                let mut last_sent = Instant::now() - Duration::from_secs(1);
                let mut had_stream = false;
                while !thread_stop.load(Ordering::Relaxed) {
                    let stream = match net::open_http_stream(
                        &parsed.host,
                        parsed.port,
                        &parsed.path,
                        parsed.use_tls,
                        &cfg,
                        parsed.authorization.as_deref(),
                    ) {
                        Ok(stream) => stream,
                        Err(e) => {
                            if !had_stream {
                                let _ = tx.send(PlayerEvent::Error(format!(
                                    "HTTP stream failed: {e}"
                                )));
                            }
                            break;
                        }
                    };
                    had_stream = true;
                    let content_type = stream.content_type.to_ascii_lowercase();
                    let is_mjpeg = content_type.contains("multipart")
                        || content_type.contains("mjpeg")
                        || content_type.contains("mixed-replace");
                    if is_mjpeg {
                        if let Err(e) = pump_mjpeg(stream, &thread_stop, &tx, &mut last_sent) {
                            if !thread_stop.load(Ordering::Relaxed) {
                                let _ = tx.send(PlayerEvent::Error(format!(
                                    "HTTP stream read failed: {e}"
                                )));
                            }
                            break;
                        }
                        if thread_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    } else {
                        match read_snapshot_frame(stream, &thread_stop) {
                            Ok(frame) => {
                                if tx.send(PlayerEvent::Frame(frame)).is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                if !thread_stop.load(Ordering::Relaxed) {
                                    let _ = tx.send(PlayerEvent::Error(format!(
                                        "HTTP snapshot failed: {e}"
                                    )));
                                }
                                break;
                            }
                        }
                        let mut waited = 0u64;
                        while waited < 400 && !thread_stop.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_millis(50));
                            waited += 50;
                        }
                    }
                }
                let _ = tx.send(PlayerEvent::Ended);
            })
            .map_err(|e| format!("cannot spawn HTTP player thread: {e}"))?;
        Ok(Self {
            stop,
            frames: rx,
            child: Arc::new(Mutex::new(None)),
        })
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
    fn native_http_player_decodes_mjpeg_frame_without_ffmpeg() {
        use std::io::Write;
        let mut jpeg = Vec::new();
        image::DynamicImage::new_rgb8(16, 12)
            .write_to(&mut std::io::Cursor::new(&mut jpeg), ImageFormat::Jpeg)
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req = [0u8; 1024];
                let _ = stream.read(&mut req);
                let head = "HTTP/1.0 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=frame\r\nConnection: close\r\n\r\n--frame\r\nContent-Type: image/jpeg\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&jpeg);
                let _ = stream.write_all(b"\r\n--frame--\r\n");
            }
        });
        let player = EmbeddedPlayer::start(&format!("http://127.0.0.1:{port}/mjpg/video.mjpg")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got = None;
        while Instant::now() < deadline {
            match player.frames.recv_timeout(Duration::from_millis(200)) {
                Ok(PlayerEvent::Frame(frame)) => {
                    got = Some(frame);
                    break;
                }
                Ok(PlayerEvent::Error(e)) => panic!("native player error: {e}"),
                Ok(PlayerEvent::Ended) => break,
                Err(_) => {}
            }
        }
        player.stop();
        server.join().unwrap();
        let frame = got.expect("no native MJPEG frame");
        assert_eq!((frame.width, frame.height), (16, 12));
        assert_eq!(frame.pixels.len(), 16 * 12 * 4);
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
