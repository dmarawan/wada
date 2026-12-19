//! Retain an opaque BGRA texture across flips. Direct2D samples that same
//! DXGI surface for the scaled blit. Back buffers have no damage history.
use anyhow::{Context, Result, ensure};
use wada_core::display::{Frame, Mode};
use windows::{
    Win32::{
        Foundation::{HMODULE, HWND},
        Graphics::{
            Direct2D::{Common::*, *},
            Direct3D::*,
            Direct3D11::*,
            Dxgi::{Common::*, *},
        },
    },
    core::Interface,
};

fn destination(mode: Mode, width: u32, height: u32) -> D2D_RECT_F {
    let (w, h) = (width as f32, height as f32);
    let scale = (w / mode.width as f32).min(h / mode.height as f32);
    let x = (w - mode.width as f32 * scale) / 2.;
    let y = (h - mode.height as f32 * scale) / 2.;
    D2D_RECT_F {
        left: x,
        top: y,
        right: w - x,
        bottom: h - y,
    }
}

const FORMAT: DXGI_FORMAT = DXGI_FORMAT_B8G8R8A8_UNORM;
const SAMPLE: DXGI_SAMPLE_DESC = DXGI_SAMPLE_DESC {
    Count: 1,
    Quality: 0,
};

pub(super) struct Graphics {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    draw: ID2D1DeviceContext,
    swap: IDXGISwapChain1,
    size: (u32, u32),
    source: Option<(Mode, ID3D11Texture2D, ID2D1Bitmap1)>,
}

impl Graphics {
    pub(super) fn new(hwnd: HWND, driver: D3D_DRIVER_TYPE) -> Result<Self> {
        let mut device = None;
        let mut context = None;
        // SAFETY: The caller owns the window. The device, swapchain and
        // contexts stay on this thread and COM references own their resources.
        unsafe {
            D3D11CreateDevice(
                None,
                driver,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )?;
            let device = device.context("creating D3D11 device")?;
            let context = context.context("creating D3D11 device context")?;
            let dxgi: IDXGIDevice = device.cast()?;
            let factory: IDXGIFactory2 = dxgi.GetAdapter()?.GetParent()?;
            let swap = factory.CreateSwapChainForHwnd(
                &device,
                hwnd,
                &DXGI_SWAP_CHAIN_DESC1 {
                    Width: 1,
                    Height: 1,
                    Format: FORMAT,
                    SampleDesc: SAMPLE,
                    BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                    BufferCount: 2,
                    SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                    AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                    ..Default::default()
                },
                None,
                None,
            )?;
            factory.MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER)?;
            let draw = D2D1CreateDevice(&dxgi, None)?
                .CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE)?;
            draw.SetUnitMode(D2D1_UNIT_MODE_PIXELS);
            Ok(Self {
                device,
                context,
                draw,
                swap,
                size: (0, 0),
                source: None,
            })
        }
    }

    fn bitmap(&self, surface: &IDXGISurface, options: D2D1_BITMAP_OPTIONS) -> Result<ID2D1Bitmap1> {
        let props = D2D1_BITMAP_PROPERTIES1 {
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: FORMAT,
                alphaMode: D2D1_ALPHA_MODE_IGNORE,
            },
            dpiX: 96.,
            dpiY: 96.,
            bitmapOptions: options,
            ..Default::default()
        };
        // SAFETY: Both surfaces belong to our device and match this format.
        Ok(unsafe {
            self.draw
                .CreateBitmapFromDxgiSurface(surface, Some(&props))?
        })
    }

    pub(super) fn has_image(&self) -> bool {
        self.source.is_some()
    }

    pub(super) fn invalidate(&mut self) {
        self.source = None;
    }

    // Called only with frames already accepted by the wire state machine.
    pub(super) fn upload(&mut self, mode: Mode, frame: &Frame) -> Result<bool> {
        if self.source.as_ref().map(|(m, _, _)| *m) != Some(mode) {
            if frame.base != 0 {
                return Ok(false);
            }
            let mut texture = None;
            let desc = D3D11_TEXTURE2D_DESC {
                Width: mode.width,
                Height: mode.height,
                MipLevels: 1,
                ArraySize: 1,
                Format: FORMAT,
                SampleDesc: SAMPLE,
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                ..Default::default()
            };
            // SAFETY: Valid single-sample texture. The first frame fills every texel.
            unsafe {
                self.device
                    .CreateTexture2D(&desc, None, Some(&mut texture))?
            };
            let texture = texture.context("creating the display texture")?;
            let bitmap = self.bitmap(&texture.cast()?, D2D1_BITMAP_OPTIONS_NONE)?;
            self.source = Some((mode, texture, bitmap));
        }
        let (_, texture, _) = self.source.as_ref().context("missing texture")?;
        let mut data = &frame.pixels[..];
        for r in &frame.rects {
            let region = D3D11_BOX {
                left: r.x,
                top: r.y,
                front: 0,
                right: r.x + r.width,
                bottom: r.y + r.height,
                back: 1,
            };
            let pitch = r.width * 4;
            let (pixels, rest) = data
                .split_at_checked((pitch * r.height) as usize)
                .context("short upload")?;
            // SAFETY: Exact packed row pitch and byte count, validated bounds.
            // UpdateSubresource consumes the caller's bytes before returning.
            unsafe {
                self.context.UpdateSubresource(
                    texture,
                    0,
                    Some(&region),
                    pixels.as_ptr().cast(),
                    pitch,
                    0,
                )
            };
            data = rest;
        }
        ensure!(data.is_empty(), "trailing upload data");
        Ok(true)
    }

    pub(super) fn present(&mut self, width: u32, height: u32) -> Result<()> {
        let (mode, _, bitmap) = self.source.as_ref().context("no retained image")?;
        // SAFETY: Unbind before resizing. The transient back-buffer surface
        // and bitmap never outlive this draw and aren't reused across flips.
        unsafe {
            if self.size != (width, height) {
                self.draw.SetTarget(None);
                self.swap
                    .ResizeBuffers(0, width, height, FORMAT, DXGI_SWAP_CHAIN_FLAG(0))?;
                self.size = (width, height);
            }
            let surface: IDXGISurface = self.swap.GetBuffer(0)?;
            let target = self.bitmap(
                &surface,
                D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
            )?;
            self.draw.SetTarget(&target);
            self.draw.BeginDraw();
            self.draw.Clear(Some(&D2D1_COLOR_F {
                a: 1.,
                ..Default::default()
            }));
            self.draw.DrawBitmap(
                bitmap,
                Some(&destination(*mode, width, height)),
                1.,
                D2D1_INTERPOLATION_MODE_LINEAR,
                None,
                None,
            );
            let result = self.draw.EndDraw(None, None);
            self.draw.SetTarget(None);
            result?;
            self.swap.Present(1, DXGI_PRESENT(0)).ok()?;
        }
        Ok(())
    }
}

#[test]
fn letterboxes_in_physical_pixels() {
    let r = destination(
        Mode {
            width: 1280,
            height: 720,
            hz: 60,
        },
        1600,
        1000,
    );
    assert_eq!([r.left, r.top, r.right, r.bottom], [0., 50., 1600., 950.]);
}

#[cfg(test)]
impl Graphics {
    // Read back only the initialized row bytes, excluding driver padding.
    fn readback(&self) -> Result<Vec<u8>> {
        let (mode, texture, _) = self.source.as_ref().context("missing image")?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: A single staging texture remains mapped through all rows.
        unsafe {
            texture.GetDesc(&mut desc);
            desc.BindFlags = 0;
            desc.Usage = D3D11_USAGE_STAGING;
            desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
            let mut staging = None;
            self.device
                .CreateTexture2D(&desc, None, Some(&mut staging))?;
            let staging = staging.context("staging texture")?;
            self.context.CopyResource(&staging, texture);
            let mut view = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut view))?;
            let mut bytes = Vec::new();
            for row in 0..mode.height {
                let start = view.pData.cast::<u8>().add((row * view.RowPitch) as usize);
                bytes.extend_from_slice(std::slice::from_raw_parts(
                    start,
                    (4 * mode.width) as usize,
                ));
            }
            self.context.Unmap(&staging, 0);
            Ok(bytes)
        }
    }
}

#[test]
fn warp_retains_pixels_across_flips_and_rejects_a_delta_after_loss() -> Result<()> {
    use wada_core::display::Rect;
    let mode = Mode {
        width: 320,
        height: 200,
        hz: 60,
    };
    let hwnd = super::window(mode, false)?;
    let mut gpu = Graphics::new(hwnd, D3D_DRIVER_TYPE_WARP)?;
    let mut full = Frame {
        captured_ns: 0,
        sequence: 1,
        base: 0,
        rects: vec![mode.screen()],
        pixels: [3, 7, 111, 255].repeat(320 * 200),
    };
    assert!(gpu.upload(mode, &full)?);
    gpu.present(320, 200)?;
    assert_eq!(gpu.readback()?, full.pixels);
    let delta = Frame {
        captured_ns: 0,
        sequence: 2,
        base: 1,
        rects: vec![
            Rect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            },
            Rect {
                x: 318,
                y: 198,
                width: 2,
                height: 2,
            },
        ],
        pixels: [201, 1, 9, 255].repeat(5),
    };
    assert!(gpu.upload(mode, &delta)?);
    gpu.present(480, 270)?;
    for index in [0, 63678, 63679, 63998, 63999] {
        full.pixels[index * 4..index * 4 + 4].copy_from_slice(&[201, 1, 9, 255]);
    }
    assert!(gpu.readback()? == full.pixels);
    gpu.invalidate();
    assert!(!gpu.upload(mode, &delta)?);
    assert!(gpu.upload(mode, &full)?);
    gpu.present(480, 270)?;
    drop(gpu);
    // SAFETY: This is the hidden test window created on the current thread.
    unsafe {
        windows::Win32::UI::WindowsAndMessaging::DestroyWindow(hwnd)?;
    }
    Ok(())
}
