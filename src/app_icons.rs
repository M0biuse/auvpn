//! Executable resource extraction on the discovery worker, never the UI thread.
use std::{collections::HashMap, ffi::c_void, sync::{Mutex, OnceLock}};
use slint::{SharedPixelBuffer, Rgba8Pixel};
type Handle = *mut c_void;
#[repr(C)]
struct BitmapInfo { size: u32, width: i32, height: i32, planes: u16, bits: u16, compression: u32, image_size: u32, x: i32, y: i32, used: u32, important: u32, colors: [u32; 3] }
#[link(name = "user32")]
extern "system" {
    fn PrivateExtractIconsW(path: *const u16, index: i32, width: i32, height: i32, icons: *mut Handle, ids: *mut u32, count: u32, flags: u32) -> u32;
    fn DestroyIcon(icon: Handle) -> i32;
    fn DrawIconEx(dc: Handle, x: i32, y: i32, icon: Handle, width: i32, height: i32, step: u32, brush: Handle, flags: u32) -> i32;
}
#[link(name = "gdi32")]
extern "system" {
    fn CreateCompatibleDC(dc: Handle) -> Handle;
    fn DeleteDC(dc: Handle) -> i32;
    fn CreateDIBSection(dc: Handle, info: *const BitmapInfo, usage: u32, bits: *mut *mut c_void, section: Handle, offset: u32) -> Handle;
    fn SelectObject(dc: Handle, object: Handle) -> Handle;
    fn DeleteObject(object: isize) -> i32;
    fn GdiFlush() -> i32;
}
struct Icon(Handle);
impl Drop for Icon { fn drop(&mut self) { unsafe { if !self.0.is_null() { DestroyIcon(self.0); } } } }
struct Surface { dc: Handle, bitmap: Handle, previous: Handle, bits: *mut u8, size: u32 }
impl Drop for Surface {
    fn drop(&mut self) { unsafe { SelectObject(self.dc, self.previous); DeleteObject(self.bitmap as isize); DeleteDC(self.dc); } }
}
impl Surface {
    unsafe fn new(size: u32) -> Option<Self> {
        let dc = CreateCompatibleDC(std::ptr::null_mut());
        if dc.is_null() { return None; }
        let info = BitmapInfo { size: 40, width: size as i32, height: -(size as i32), planes: 1, bits: 32, compression: 0, image_size: 0, x: 0, y: 0, used: 0, important: 0, colors: [0; 3] };
        let mut bits = std::ptr::null_mut();
        let bitmap = CreateDIBSection(dc, &info, 0, &mut bits, std::ptr::null_mut(), 0);
        if bitmap.is_null() { DeleteDC(dc); return None; }
        let previous = SelectObject(dc, bitmap);
        if previous.is_null() || previous as isize == -1 { DeleteObject(bitmap as isize); DeleteDC(dc); return None; }
        Some(Self { dc, bitmap, previous, bits: bits.cast(), size })
    }
    unsafe fn render(&self, icon: Handle, background: u8) -> Option<Vec<u8>> {
        let bytes = (self.size * self.size * 4) as usize;
        std::ptr::write_bytes(self.bits, background, bytes);
        if DrawIconEx(self.dc, 0, 0, icon, self.size as i32, self.size as i32, 0, std::ptr::null_mut(), 3) == 0 { return None; }
        GdiFlush();
        Some(std::slice::from_raw_parts(self.bits, bytes).to_vec())
    }
}
fn pixel_size(scale: f32) -> u32 {
    (56.0 * scale.clamp(1.0, 4.0)).ceil().max(64.0) as u32
}
fn extract(path: &str, size: u32) -> Option<SharedPixelBuffer<Rgba8Pixel>> {
    if path.starts_with("\\\\") || path.contains('\0') || !std::path::Path::new(path).is_file() { return None; }
    let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    unsafe {
        // Ask Windows to select the best EXE resource at physical DPI resolution.
        let mut handle = std::ptr::null_mut();
        let result = PrivateExtractIconsW(wide.as_ptr(), 0, size as i32, size as i32, &mut handle, std::ptr::null_mut(), 1, 0);
        let icon = Icon(handle);
        if result != 1 || icon.0.is_null() { return None; }
        let surface = Surface::new(size)?;
        let black = surface.render(icon.0, 0)?;
        let white = surface.render(icon.0, 255)?;
        let mut output = SharedPixelBuffer::<Rgba8Pixel>::new(size, size);
        for ((dst, b), w) in output.make_mut_bytes().chunks_exact_mut(4).zip(black.chunks_exact(4)).zip(white.chunks_exact(4)) {
            // Recover transparency for both legacy masks and alpha resources.
            let alpha = 255 - w[0].saturating_sub(b[0]);
            for channel in 0..3 { dst[channel] = if alpha == 0 { 0 } else { ((b[2-channel] as u32 * 255 / alpha as u32).min(255)) as u8 }; }
            dst[3] = alpha;
        }
        Some(output)
    }
}
pub fn load(path: &str, scale: f32) -> Option<SharedPixelBuffer<Rgba8Pixel>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, u32), Option<SharedPixelBuffer<Rgba8Pixel>>>>> = OnceLock::new();
    let size = pixel_size(scale);
    let mut cache = CACHE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    cache.entry((path.to_lowercase(), size)).or_insert_with(|| extract(path, size)).clone()
}
#[cfg(test)]
mod tests {
    #[test]
    fn unavailable_paths_have_no_fake_icon() {
        assert!(super::load("Z:\\missing-auvpn-test\\app.exe", 1.0).is_none());
        assert!(super::load("\\\\server\\share\\app.exe", 2.0).is_none());
        assert!(super::load("bad\0path", 1.0).is_none());
    }
    #[test]
    fn resolution_tracks_display_scale() {
        assert_eq!(super::pixel_size(1.0), 64);
        assert_eq!(super::pixel_size(1.5), 84);
        assert_eq!(super::pixel_size(2.0), 112);
        assert_eq!(super::pixel_size(3.0), 168);
    }
    #[test]
    fn windows_resource_has_resolution_and_transparency() {
        let path = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32\\notepad.exe");
        let icon = super::load(path.to_str().unwrap(), 2.0).expect("Windows executable resource");
        assert_eq!((icon.width(), icon.height()), (112, 112));
        assert!(icon.as_bytes().chunks_exact(4).any(|p| p[3] > 0));
        assert!(icon.as_bytes().chunks_exact(4).any(|p| p[3] == 0));
    }
}
