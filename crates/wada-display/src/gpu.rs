//! `wada-display gpu-probe`: draw with OpenGL ES on a surfaceless EGL
//! display and read the pixels back, as a GPU-composited Hyprland would for
//! every frame it sends to Windows. Under Hyper-V with a GPU partition Mesa's
//! d3d12 driver should answer. Software renderers are refused unless asked
//! for, so a quiet fallback cannot pass for the GPU.
use anyhow::{Context, Result, bail, ensure};
use glow::HasContext;
use khronos_egl as egl;
use std::time::{Duration, Instant};

const EGL_PLATFORM_SURFACELESS_MESA: egl::Enum = 0x31DD;
const GL_BGRA_EXT: u32 = 0x80E1;

pub struct Report {
    pub renderer: String,
    pub software: bool,
    pub bgra: bool,
    pub full: Stats,
    pub region: Stats,
}

pub struct Stats {
    pub width: i32,
    pub height: i32,
    pub p50: Duration,
    pub p95: Duration,
}

impl Stats {
    fn mb_per_s(&self) -> f64 {
        f64::from(self.width * self.height * 4) / self.p50.as_secs_f64() / 1e6
    }
}

fn stats(width: i32, height: i32, mut times: Vec<Duration>) -> Stats {
    times.sort();
    Stats {
        width,
        height,
        p50: times[times.len() / 2],
        p95: times[times.len() * 95 / 100],
    }
}

/// Run the probe at `width`×`height` for `frames` frames.
pub fn probe(width: i32, height: i32, frames: usize) -> Result<Report> {
    // SAFETY: Loads the system's EGL library, which stays loaded for the
    // life of `lib`, and only calls it through the typed wrapper.
    let lib =
        unsafe { egl::DynamicInstance::<egl::EGL1_5>::load_required_from_filename("libEGL.so.1") }
            .context("loading libEGL.so.1 (Mesa)")?;
    // SAFETY: The surfaceless platform takes no native display.
    let display = unsafe {
        lib.get_platform_display(
            EGL_PLATFORM_SURFACELESS_MESA,
            egl::DEFAULT_DISPLAY,
            &[egl::ATTRIB_NONE],
        )
    }
    .context("no surfaceless EGL display (EGL_MESA_platform_surfaceless)")?;
    lib.initialize(display)?;
    let extensions = lib
        .query_string(Some(display), egl::EXTENSIONS)?
        .to_string_lossy();
    ensure!(
        extensions.contains("EGL_KHR_surfaceless_context"),
        "EGL cannot make a context current without a surface"
    );
    lib.bind_api(egl::OPENGL_ES_API)?;
    let config = lib
        .choose_first_config(
            display,
            // SURFACE_TYPE defaults to windows, which a surfaceless
            // display has none of. Zero matches any config.
            &[
                egl::RENDERABLE_TYPE,
                egl::OPENGL_ES2_BIT,
                egl::SURFACE_TYPE,
                0,
                egl::NONE,
            ],
        )?
        .context("no OpenGL ES config")?;
    let context = lib.create_context(
        display,
        config,
        None,
        &[egl::CONTEXT_MAJOR_VERSION, 2, egl::NONE],
    )?;
    lib.make_current(display, None, None, Some(context))?;
    // SAFETY: The context is current on this thread for every call below.
    let report = unsafe {
        let gl = glow::Context::from_loader_function_cstr(|name| {
            name.to_str()
                .ok()
                .and_then(|n| lib.get_proc_address(n))
                .map_or(std::ptr::null(), |f| f as *const _)
        });
        run(&gl, width, height, frames)
    };
    lib.make_current(display, None, None, None)?;
    lib.destroy_context(display, context)?;
    lib.terminate(display)?;
    report
}

// SAFETY (caller): a GL context is current on this thread.
unsafe fn run(gl: &glow::Context, width: i32, height: i32, frames: usize) -> Result<Report> {
    unsafe {
        let renderer = gl.get_parameter_string(glow::RENDERER);
        let software = ["llvmpipe", "softpipe", "swrast"]
            .iter()
            .any(|s| renderer.to_lowercase().contains(s));
        let bgra = gl
            .get_parameter_string(glow::EXTENSIONS)
            .split(' ')
            .any(|e| e == "GL_EXT_read_format_bgra");
        let format = if bgra { GL_BGRA_EXT } else { glow::RGBA };

        let texture = gl.create_texture().map_err(anyhow::Error::msg)?;
        gl.bind_texture(glow::TEXTURE_2D, Some(texture));
        gl.tex_image_2d(
            glow::TEXTURE_2D,
            0,
            glow::RGBA as i32,
            width,
            height,
            0,
            glow::RGBA,
            glow::UNSIGNED_BYTE,
            glow::PixelUnpackData::Slice(None),
        );
        let fb = gl.create_framebuffer().map_err(anyhow::Error::msg)?;
        gl.bind_framebuffer(glow::FRAMEBUFFER, Some(fb));
        gl.framebuffer_texture_2d(
            glow::FRAMEBUFFER,
            glow::COLOR_ATTACHMENT0,
            glow::TEXTURE_2D,
            Some(texture),
            0,
        );
        ensure!(
            gl.check_framebuffer_status(glow::FRAMEBUFFER) == glow::FRAMEBUFFER_COMPLETE,
            "the GPU cannot render into a {width}x{height} texture"
        );
        gl.viewport(0, 0, width, height);

        let (rw, rh) = (width / 3, height / 3);
        let mut full = vec![0u8; (width * height * 4) as usize];
        let mut part = vec![0u8; (rw * rh * 4) as usize];
        let (mut full_times, mut part_times) = (Vec::new(), Vec::new());
        for i in 0..frames {
            // A background and a moving square, drawn by the GPU.
            let x = (i as i32 * 17) % (width - 64);
            gl.disable(glow::SCISSOR_TEST);
            gl.clear_color(0.0, 0.25, 0.5, 1.0);
            gl.clear(glow::COLOR_BUFFER_BIT);
            gl.enable(glow::SCISSOR_TEST);
            gl.scissor(x, 0, 64, 64);
            gl.clear_color(1.0, 1.0, 1.0, 1.0);
            gl.clear(glow::COLOR_BUFFER_BIT);
            // The read waits for drawing, as a compositor's readback would.
            let t = Instant::now();
            gl.read_pixels(
                0,
                0,
                width,
                height,
                format,
                glow::UNSIGNED_BYTE,
                glow::PixelPackData::Slice(Some(&mut full)),
            );
            full_times.push(t.elapsed());
            let t = Instant::now();
            gl.read_pixels(
                0,
                0,
                rw,
                rh,
                format,
                glow::UNSIGNED_BYTE,
                glow::PixelPackData::Slice(Some(&mut part)),
            );
            part_times.push(t.elapsed());
            check(&full, width, x, bgra).with_context(|| format!("frame {i}"))?;
        }
        ensure!(gl.get_error() == glow::NO_ERROR, "OpenGL reported an error");
        gl.delete_framebuffer(fb);
        gl.delete_texture(texture);
        Ok(Report {
            renderer,
            software,
            bgra,
            full: stats(width, height, full_times),
            region: stats(rw, rh, part_times),
        })
    }
}

// The pixels must be what was drawn: a white square in the bottom row at x,
// the background elsewhere. GL's origin is the bottom-left corner.
fn check(pixels: &[u8], width: i32, x: i32, bgra: bool) -> Result<()> {
    let at = |px: i32, py: i32| {
        let i = ((py * width + px) * 4) as usize;
        [pixels[i], pixels[i + 1], pixels[i + 2], pixels[i + 3]]
    };
    let blue = if bgra {
        [128, 64, 0, 255]
    } else {
        [0, 64, 128, 255]
    };
    let near = |a: [u8; 4], b: [u8; 4]| a.iter().zip(b).all(|(&p, q)| p.abs_diff(q) <= 1);
    ensure!(near(at(x + 32, 32), [255; 4]), "the square is missing");
    let away = if x > 100 { x - 50 } else { x + 114 };
    ensure!(
        near(at(away, 32), blue),
        "the background is wrong: {:?}",
        at(away, 32)
    );
    Ok(())
}

pub fn run_cli(args: &[String]) -> Result<()> {
    let allow_software = args.iter().any(|a| a == "--allow-software");
    let report = probe(1920, 1080, 120)?;
    println!("Renderer: {}", report.renderer);
    if report.software && !allow_software {
        bail!(
            "this is a software renderer, not the GPU. Check the GPU partition, \
             /dev/dxg and Mesa's d3d12 driver (docs/design/hyperv-gpu-p.md)"
        );
    }
    println!(
        "Readback format: {}",
        if report.bgra {
            "BGRA, no conversion"
        } else {
            "RGBA, needs a swizzle"
        }
    );
    for (what, s) in [("full frame", &report.full), ("one ninth", &report.region)] {
        println!(
            "{what} {}x{}: p50 {:.2} ms, p95 {:.2} ms, {:.0} MB/s",
            s.width,
            s.height,
            s.p50.as_secs_f64() * 1e3,
            s.p95.as_secs_f64() * 1e3,
            s.mb_per_s()
        );
    }
    Ok(())
}
