//! HR-OS Servo Browser Port
//
// Embeds the Servo browser engine into HR-OS, rendering web pages
// to the kernel's framebuffer.
//
// Architecture:
//   Servo → SoftwareRenderingContext → RGBA pixel buffer
//   → Framebuffer blit (RGBA→BGRA) → HR-OS GUI window

use std::{
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use dpi::PhysicalSize;
use servo::{
    DeviceIntPoint, DeviceIntRect, DeviceIntSize, EventLoopWaker, LoadStatus, Preferences,
    RenderingContext, ScreenGeometry, ServoBuilder, SoftwareRenderingContext, WebView,
    WebViewBuilder, WebViewDelegate,
};
use url::Url;

/// Width and height of the browser viewport.
const VIEWPORT_WIDTH: u32 = 800;
const VIEWPORT_HEIGHT: u32 = 600;

/// The HTML content to render at boot.
const BOOT_HTML: &str = concat!(
    "data:text/html,",
    "<!DOCTYPE html>",
    "<html>",
    "<head>",
    "<meta charset=\"utf-8\">",
    "<style>",
    "body{margin:0;padding:20px;",
    "background:linear-gradient(135deg,#1e3a5f 0%,#2d6a9f 50%,#4da6c9 100%);",
    "font-family:sans-serif;color:white;min-height:100vh}",
    "h1{font-size:48px;margin-bottom:10px;text-shadow:2px 2px 4px rgba(0,0,0,0.5)}",
    "h2{font-size:24px;margin-bottom:20px;opacity:0.9}",
    ".card{background:rgba(255,255,255,0.15);",
    "border-radius:12px;padding:20px;margin:10px 0;",
    "backdrop-filter:blur(10px);border:1px solid rgba(255,255,255,0.2)}",
    ".card h3{margin-top:0}",
    "</style>",
    "</head>",
    "<body>",
    "<h1>&#127760; HR-OS Web Browser</h1>",
    "<h2>Powered by Servo — Running on a Custom Kernel</h2>",
    "<div class=\"card\">",
    "<h3>&#9889; System Information</h3>",
    "<p>Architecture: x86_64 | Kernel: HR-Lang</p>",
    "<p>Display: VGA Framebuffer (Linear, 32-bit BGRA)</p>",
    "<p>Features: JIT Compiler, ExFAT, TCP/IP, WASM</p>",
    "</div>",
    "<div class=\"card\">",
    "<h3>&#128187; About This Page</h3>",
    "<p>Rendered by <strong>Servo</strong> on <strong>HR-OS</strong> — ",
    "a custom OS written in <em>HR-Lang</em>.</p>",
    "<p>Pipeline: HTML/CSS → Servo → WebRender → Framebuffer</p>",
    "</div>",
    "<script>",
    "document.body.insertAdjacentHTML('beforeend',",
    "'<div class=\"card\"><h3>&#9881; JavaScript Active</h3>",
    "<p>JS execution confirmed at: ' + new Date().toISOString() + '</p></div>');",
    "</script>",
    "</body></html>",
);

/// EventLoopWaker for HR-OS.
#[derive(Clone)]
struct HrOsEventLoopWaker {
    flag: Arc<AtomicBool>,
}

impl EventLoopWaker for HrOsEventLoopWaker {
    fn clone_box(&self) -> Box<dyn EventLoopWaker> {
        Box::new(self.clone())
    }

    fn wake(&self) {
        self.flag.store(true, Ordering::Release);
    }
}

/// WebView delegate for handling rendering callbacks.
struct HrOsDelegate {
    needs_composite: Arc<AtomicBool>,
    load_complete: Arc<AtomicBool>,
    screenshot_done: Arc<AtomicBool>,
    screenshot_image: Arc<Mutex<Option<image::RgbaImage>>>,
}

impl WebViewDelegate for HrOsDelegate {
    fn screen_geometry(&self, _webview: WebView) -> Option<ScreenGeometry> {
        let size = DeviceIntSize::new(VIEWPORT_WIDTH as i32, VIEWPORT_HEIGHT as i32);
        Some(ScreenGeometry {
            size,
            available_size: size,
            window_rect: DeviceIntRect::from_origin_and_size(DeviceIntPoint::zero(), size),
        })
    }

    fn notify_new_frame_ready(&self, webview: WebView) {
        webview.paint();
        self.needs_composite.store(true, Ordering::Release);
    }

    fn notify_load_status_changed(&self, webview: WebView, status: LoadStatus) {
        match status {
            LoadStatus::Complete => {
                eprintln!("[SERVO] Page load complete — requesting screenshot");
                self.load_complete.store(true, Ordering::Release);

                // Use Servo's built-in screenshot API which properly synchronizes
                // with WebRender's rendering pipeline
                let screenshot_done = self.screenshot_done.clone();
                let screenshot_image = self.screenshot_image.clone();
                webview.take_screenshot(None, move |result| {
                    match result {
                        Ok(image) => {
                            eprintln!(
                                "[SERVO] Screenshot captured: {}x{}",
                                image.width(),
                                image.height()
                            );
                            *screenshot_image.lock().unwrap() = Some(image);
                        }
                        Err(e) => {
                            eprintln!("[SERVO] Screenshot failed: {:?}", e);
                        }
                    }
                    screenshot_done.store(true, Ordering::Release);
                });
            }
            LoadStatus::Started => {
                eprintln!("[SERVO] Page load started");
            }
            _ => {}
        }
    }
}

/// RGBA→BGRA blit for VGA framebuffer.
unsafe fn blit_rgba_to_bgra(rgba: &[u8], fb: *mut u8, width: u32, height: u32) {
    let pixels = (width * height) as usize;
    for i in 0..pixels {
        let off = i * 4;
        unsafe {
            *fb.add(off + 0) = *rgba.as_ptr().add(off + 2); // B
            *fb.add(off + 1) = *rgba.as_ptr().add(off + 1); // G
            *fb.add(off + 2) = *rgba.as_ptr().add(off + 0); // R
            *fb.add(off + 3) = *rgba.as_ptr().add(off + 3); // A
        }
    }
}

fn acquire_gui_framebuffer() -> (*mut u8, Option<Vec<u8>>) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let (_, _, shm_id) = libhr_user::gui::gui_get_info();
        let ptr = libhr_user::gui::gui_map_framebuffer(shm_id);
        if ptr.is_null() {
            panic!("Failed to map GUI framebuffer!");
        }
        libhr_user::gui::gui_create_window(0, 0, VIEWPORT_WIDTH as i64, VIEWPORT_HEIGHT as i64);
        (ptr, None)
    }

    #[cfg(target_arch = "wasm32")]
    {
        let mut wasm_fb = vec![0u8; (VIEWPORT_WIDTH * VIEWPORT_HEIGHT * 4) as usize];
        let ptr = wasm_fb.as_mut_ptr();
        libhr_user::gui::gui_create_window(0, 0, VIEWPORT_WIDTH as i64, VIEWPORT_HEIGHT as i64);
        (ptr, Some(wasm_fb))
    }
}

fn present_rendered_gl_frame(
    rendering_context: &SoftwareRenderingContext,
    fb_ptr: *mut u8,
    frame_count: u64,
) {
    if let Err(err) = rendering_context.make_current() {
        eprintln!("[SERVO] make_current error: {:?}", err);
    }
    rendering_context.prepare_for_rendering();

    let rect = webrender_api::units::DeviceIntRect::from_origin_and_size(
        webrender_api::units::DeviceIntPoint::zero(),
        webrender_api::units::DeviceIntSize::new(VIEWPORT_WIDTH as i32, VIEWPORT_HEIGHT as i32),
    );

    if let Some(image) = rendering_context.read_to_image(rect) {
        let non_white: usize = image
            .pixels()
            .filter(|p| p.0[0] != 255 || p.0[1] != 255 || p.0[2] != 255)
            .count();
        eprintln!(
            "[SERVO] Frame {} GL read: {}x{}, non-white pixels: {}",
            frame_count,
            image.width(),
            image.height(),
            non_white
        );

        if non_white > 0 || frame_count <= 2 {
            let path = format!("/tmp/servo_gl_frame_{}.png", frame_count);
            if let Err(err) = image.save(&path) {
                eprintln!("[SERVO] Failed to save GL readback to {}: {}", path, err);
            } else {
                eprintln!("[SERVO] Saved GL readback to {}", path);
            }
        }

        let rgba_bytes = image.as_raw();
        unsafe {
            blit_rgba_to_bgra(rgba_bytes, fb_ptr, VIEWPORT_WIDTH, VIEWPORT_HEIGHT);

            #[cfg(target_arch = "wasm32")]
            {
                extern "C" {
                    fn hros_gui_blit_wasm(ptr: u32, w: u32, h: u32);
                }
                hros_gui_blit_wasm(fb_ptr as u32, VIEWPORT_WIDTH, VIEWPORT_HEIGHT);
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                libhr_user::gui::gui_blit(0, 0, VIEWPORT_WIDTH as i64, VIEWPORT_HEIGHT as i64);
            }
        }
    } else {
        eprintln!(
            "[SERVO] Frame {} GL read: FAILED (returned None)",
            frame_count
        );
    }

    rendering_context.present();
}

fn save_final_screenshot(screenshot_image: &Mutex<Option<image::RgbaImage>>, frame_count: u64) {
    eprintln!("[SERVO] *** PAGE RENDERED — SCREENSHOT READY ***");
    eprintln!("[SERVO] Rendered {} frames total", frame_count);

    let image = screenshot_image
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(image) = image {
        let screenshot_path = "/tmp/servo_desktop.png";
        eprintln!("[SERVO] Saving screenshot to {}", screenshot_path);
        image.save(screenshot_path).unwrap_or_else(|e| {
            eprintln!("[SERVO] Failed to save screenshot: {}", e);
        });
        eprintln!(
            "[SERVO] Screenshot saved ({}x{}, {} bytes raw)",
            image.width(),
            image.height(),
            image.as_raw().len()
        );
    } else {
        eprintln!("[SERVO] WARNING: Screenshot callback completed but no image was captured");
    }
}

/// Entry point for the HR-OS Servo browser.
fn main() {
    env_logger::init();
    eprintln!("[SERVO] Starting HR-OS Web Browser...");

    let (fb_ptr, _wasm_backing) = acquire_gui_framebuffer();

    libhr_user::thread::spawn(move || loop {
        let event = libhr_user::gui::gui_get_event();
        if event < 0 {
            break;
        }
        std::thread::yield_now();
    });

    let rendering_context = Rc::new(
        SoftwareRenderingContext::new(PhysicalSize {
            width: VIEWPORT_WIDTH,
            height: VIEWPORT_HEIGHT,
        })
        .expect("Failed to create SoftwareRenderingContext"),
    );
    rendering_context
        .make_current()
        .expect("Failed to make rendering context current");

    let waker_flag = Arc::new(AtomicBool::new(false));
    let waker = Box::new(HrOsEventLoopWaker { flag: waker_flag });

    let servo = ServoBuilder::default()
        .preferences(Preferences::default())
        .event_loop_waker(waker)
        .build();

    let needs_composite = Arc::new(AtomicBool::new(false));
    let load_complete = Arc::new(AtomicBool::new(false));
    let screenshot_done = Arc::new(AtomicBool::new(false));
    let screenshot_image: Arc<Mutex<Option<image::RgbaImage>>> = Arc::new(Mutex::new(None));

    let delegate = Rc::new(HrOsDelegate {
        needs_composite: needs_composite.clone(),
        load_complete,
        screenshot_done: screenshot_done.clone(),
        screenshot_image: screenshot_image.clone(),
    });

    let target_url_str = std::env::args()
        .nth(1)
        .unwrap_or_else(|| BOOT_HTML.to_string());
    let url = Url::parse(&target_url_str).expect("Failed to parse target URL");
    eprintln!("[SERVO] Loading URL: {}", target_url_str);

    let webview = WebViewBuilder::new(&servo, rendering_context.clone())
        .delegate(delegate)
        .url(url)
        .build();
    webview.focus();
    webview.show();

    eprintln!("[SERVO] WebView created, entering event loop...");
    let mut frame_count: u64 = 0;

    loop {
        servo.spin_event_loop();

        if needs_composite.swap(false, Ordering::AcqRel) {
            frame_count += 1;
            present_rendered_gl_frame(&rendering_context, fb_ptr, frame_count);
        }

        if screenshot_done.load(Ordering::Acquire) {
            save_final_screenshot(&screenshot_image, frame_count);
            break;
        }

        std::thread::yield_now();
    }
}

#[no_mangle]
pub extern "C" fn hr_debug_log(_msg: *const u8) {}
#[no_mangle]
pub extern "C" fn hr_set_exception_recovery() -> u64 {
    0
}
#[no_mangle]
pub extern "C" fn hr_clear_exception_recovery() {}
