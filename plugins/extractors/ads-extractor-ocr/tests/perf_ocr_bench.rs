//! Ignored `--release` performance and allocation benchmarks for `ads-extractor-ocr` (`PERF-19`).
//!
//! Run with:
//! ```bash
//! cargo test --release -p ads-extractor-ocr --test perf_ocr_bench -- --ignored --nocapture --test-threads=1
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use ads_extractor_ocr::config::OcrConfig;
use ads_extractor_ocr::ocr::{
    MAX_REC_MICRO_BATCH, REC_IMAGE_HEIGHT, REC_MAX_WIDTH, REC_MIN_WIDTH, TextBox,
    compute_det_resize_dims, compute_rec_crop_widths, effective_rec_batch_size,
    preprocess_det_into, write_rec_crop_chw,
};
use ads_extractor_ocr::raster::decode_tiff_page_at;
use image::imageops::{FilterType, crop_imm, resize};
use image::{Rgb, RgbImage};
use ndarray::Array4;
use tiff::decoder::{Decoder as TiffDecoder, DecodingResult, Limits as TiffLimits};
use tiff::encoder::TiffEncoder;
use tiff::encoder::colortype::RGB8;

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: Delegates directly to the standard system allocator with identical layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: Delegates directly to the standard system allocator with identical layout.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: Delegates directly to the standard system allocator with identical arguments.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to the standard system allocator with identical arguments.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    let c0 = ALLOC_COUNT.load(Ordering::Relaxed);
    let b0 = ALLOC_BYTES.load(Ordering::Relaxed);
    let res = f();
    let c1 = ALLOC_COUNT.load(Ordering::Relaxed);
    let b1 = ALLOC_BYTES.load(Ordering::Relaxed);
    (res, c1.saturating_sub(c0), b1.saturating_sub(b0))
}

fn median_ms(samples: &mut [f64]) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2] * 1_000.0
}

#[allow(clippy::cast_possible_truncation)]
fn build_50_page_multistrip_tiff(pages: usize, width: u32, height: u32) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut enc = TiffEncoder::new(&mut buf).expect("create TIFF encoder");
        let mut raw = vec![0u8; (width as usize) * (height as usize) * 3];
        for page_idx in 0..pages {
            raw.fill(((page_idx * 19 + 7) & 0xFF) as u8);
            let mut img_enc = enc.new_image::<RGB8>(width, height).expect("new TIFF IFD");
            // 2 rows per strip -> 256 strips per 512x512 page so each IFD carries realistic
            // multi-entry StripOffsets and StripByteCounts tables.
            img_enc.rows_per_strip(2).expect("set rows_per_strip");
            img_enc.write_data(&raw).expect("write page strips");
        }
    }
    buf.into_inner()
}

/// Legacy `O(page_idx)` sequential `next_image()` loop previously in `resolve_raster_locator`.
fn legacy_linear_decode_tiff_page(bytes: &[u8], page_idx: usize, cfg: &OcrConfig) -> RgbImage {
    let mut limits = TiffLimits::default();
    let buf_limit = usize::try_from(
        cfg.max_image_pixels
            .saturating_mul(16)
            .max(16 * 1024 * 1024),
    )
    .unwrap_or(usize::MAX);
    limits.decoding_buffer_size = buf_limit;
    limits.intermediate_buffer_size = buf_limit;
    limits.ifd_value_size = 16 * 1024 * 1024;

    let mut decoder = TiffDecoder::new(Cursor::new(bytes))
        .expect("open TIFF")
        .with_limits(limits);
    for _ in 0..page_idx {
        assert!(decoder.more_images());
        decoder.next_image().expect("next_image");
    }
    let (w, h) = decoder.dimensions().expect("dims");
    let _colortype = decoder.colortype().expect("colortype");
    let DecodingResult::U8(samples) = decoder.read_image().expect("read_image") else {
        panic!("expected U8");
    };
    RgbImage::from_raw(w, h, samples).expect("rgb8")
}

/// Legacy `preprocess_det` that cloned `img` even when no resize was required and allocated a
/// fresh `Array4::<f32>::zeros` per page.
fn legacy_preprocess_det(img: &RgbImage, det_max_side_len: u32) -> Array4<f32> {
    const MEAN: [f32; 3] = [0.485, 0.456, 0.406];
    const STD: [f32; 3] = [0.229, 0.224, 0.225];
    let (target_w, target_h) = compute_det_resize_dims(img.width(), img.height(), det_max_side_len);
    let resized = if img.width() == target_w && img.height() == target_h {
        img.clone()
    } else {
        resize(img, target_w, target_h, FilterType::Triangle)
    };
    let h = target_h as usize;
    let w = target_w as usize;
    let mut tensor = Array4::<f32>::zeros((1, 3, h, w));
    for y in 0..h {
        for x in 0..w {
            #[allow(clippy::cast_possible_truncation)]
            let px = resized.get_pixel(x as u32, y as u32);
            for c in 0..3 {
                tensor[[0, c, y, x]] = (f32::from(px[c]) / 255.0 - MEAN[c]) / STD[c];
            }
        }
    }
    tensor
}

/// Legacy per-crop `crop_rgb` + `preprocess_rec` allocating an owned `RgbImage` and a fresh
/// `Array4::<f32>::zeros` for each of the up to 1,000 crops on a page.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn legacy_prepare_1000_crops(page: &RgbImage, boxes: &[TextBox]) -> f32 {
    let mut checksum = 0.0f32;
    for bbox in boxes {
        let crop = crop_imm(page, bbox.x0, bbox.y0, bbox.width(), bbox.height()).to_image();
        let aspect = crop.width().max(1) as f32 / crop.height().max(1) as f32;
        let target_w = ((REC_IMAGE_HEIGHT as f32 * aspect).ceil() as u32).clamp(1, REC_MAX_WIDTH);
        let resized = resize(&crop, target_w, REC_IMAGE_HEIGHT, FilterType::Triangle);
        let h = REC_IMAGE_HEIGHT as usize;
        let tensor_w = target_w.max(REC_MIN_WIDTH) as usize;
        let mut tensor = Array4::<f32>::zeros((1, 3, h, tensor_w));
        for y in 0..h {
            for x in 0..(target_w as usize) {
                let px = resized.get_pixel(x as u32, y as u32);
                for c in 0..3 {
                    tensor[[0, c, y, x]] = (f32::from(px[c]) / 255.0 - 0.5) / 0.5;
                }
            }
        }
        checksum += tensor[[0, 0, 0, 0]];
    }
    checksum
}

fn optimized_prepare_1000_crops(page: &RgbImage, boxes: &[TextBox]) -> f32 {
    let mut plans: Vec<(u32, u32, u32, u32, u32, usize)> = boxes
        .iter()
        .map(|b| {
            let (tw, tensor_w) = compute_rec_crop_widths(b.width(), b.height());
            (b.x0, b.y0, b.width(), b.height(), tw, tensor_w)
        })
        .collect();
    plans.sort_by_key(|p| p.5);

    let h = REC_IMAGE_HEIGHT as usize;
    let mut max_floats = 0usize;
    let mut idx = 0usize;
    while idx < plans.len() {
        let tw = plans[idx].5;
        let mut end = idx + 1;
        while end < plans.len() && plans[end].5 == tw {
            end += 1;
        }
        let batch_len = (end - idx).min(effective_rec_batch_size(tw, MAX_REC_MICRO_BATCH));
        max_floats = max_floats.max(batch_len * 3 * h * tw);
        idx = end;
    }

    let mut tensor_buf: Vec<f32> = Vec::with_capacity(max_floats);
    let mut checksum = 0.0f32;
    let mut cursor = 0usize;
    while cursor < plans.len() {
        let tensor_w = plans[cursor].5;
        let mut end = cursor + 1;
        while end < plans.len() && plans[end].5 == tensor_w {
            end += 1;
        }
        let chunk_cap = effective_rec_batch_size(tensor_w, MAX_REC_MICRO_BATCH);
        let single_elems = 3 * h * tensor_w;
        for chunk in plans[cursor..end].chunks(chunk_cap) {
            tensor_buf.resize(chunk.len() * single_elems, 0.0);
            for (slot, &(x0, y0, cw, ch, target_w, tw)) in chunk.iter().enumerate() {
                let view = crop_imm(page, x0, y0, cw, ch);
                let dst = &mut tensor_buf[slot * single_elems..(slot + 1) * single_elems];
                write_rec_crop_chw(&*view, target_w, tw, dst);
                checksum += dst[0];
            }
        }
        cursor = end;
    }

    let cap = tensor_buf.capacity();
    tensor_buf.fill(0.0);
    tensor_buf.resize(cap, 0.0);
    std::hint::black_box(tensor_buf.as_mut_slice());
    checksum
}

#[test]
#[ignore = "release benchmark: cargo test --release -p ads-extractor-ocr --test perf_ocr_bench -- --ignored --nocapture --test-threads=1"]
#[allow(clippy::cast_precision_loss)]
fn bench_multipage_tiff_targeted_page_49_of_50() {
    const PAGES: usize = 50;
    const TARGET_PAGE_IDX: usize = 49;
    const REPS: usize = 50;

    let tiff_bytes = build_50_page_multistrip_tiff(PAGES, 512, 512);
    let cfg = OcrConfig::default();

    let (legacy_img, legacy_allocs, legacy_bytes) =
        measure_allocs(|| legacy_linear_decode_tiff_page(&tiff_bytes, TARGET_PAGE_IDX, &cfg));
    let (opt_img, opt_allocs, opt_bytes) = measure_allocs(|| {
        decode_tiff_page_at(&tiff_bytes, TARGET_PAGE_IDX, &cfg)
            .expect("decode_tiff_page_at")
            .expect("page 49 present")
    });
    assert_eq!(legacy_img.as_raw(), opt_img.as_raw());

    let mut legacy_samples = Vec::with_capacity(7);
    for run in 0..8 {
        let t0 = Instant::now();
        for _ in 0..REPS {
            let img = legacy_linear_decode_tiff_page(&tiff_bytes, TARGET_PAGE_IDX, &cfg);
            std::hint::black_box(img);
        }
        if run > 0 {
            legacy_samples.push(t0.elapsed().as_secs_f64() / (REPS as f64));
        }
    }

    let mut opt_samples = Vec::with_capacity(7);
    for run in 0..8 {
        let t0 = Instant::now();
        for _ in 0..REPS {
            let img = decode_tiff_page_at(&tiff_bytes, TARGET_PAGE_IDX, &cfg)
                .unwrap()
                .unwrap();
            std::hint::black_box(img);
        }
        if run > 0 {
            opt_samples.push(t0.elapsed().as_secs_f64() / (REPS as f64));
        }
    }

    let legacy_ms = median_ms(&mut legacy_samples);
    let opt_ms = median_ms(&mut opt_samples);
    println!(
        "[bench] TIFF page 49/50 decode: before={:.3} ms (allocs={legacy_allocs}, bytes={legacy_bytes}) -> after={:.3} ms (allocs={opt_allocs}, bytes={opt_bytes}), speedup={:.2}x",
        legacy_ms,
        opt_ms,
        legacy_ms / opt_ms
    );
}

#[test]
#[ignore = "release benchmark: cargo test --release -p ads-extractor-ocr --test perf_ocr_bench -- --ignored --nocapture --test-threads=1"]
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn bench_preprocess_det_no_resize_and_reused_buffer() {
    const DET_PAGES: usize = 20;
    let mut frame = RgbImage::new(960, 960);
    for (idx, px) in frame.pixels_mut().enumerate() {
        *px = Rgb([
            (idx & 0xFF) as u8,
            ((idx >> 3) & 0xFF) as u8,
            ((idx >> 5) & 0xFF) as u8,
        ]);
    }

    // Verify bit-for-bit tensor equivalence once before timing.
    let ref_det = legacy_preprocess_det(&frame, 960);
    let mut check_buf = Vec::new();
    let (dh, dw) = preprocess_det_into(&frame, 960, &mut check_buf);
    assert_eq!((dh, dw), (960, 960));
    let ref_slice = ref_det.as_slice().expect("standard layout");
    assert_eq!(check_buf.len(), ref_slice.len());
    for (a, b) in check_buf.iter().zip(ref_slice.iter()) {
        assert_eq!(a.to_bits(), b.to_bits());
    }
    drop(ref_det);
    drop(check_buf);

    let ((), det_legacy_allocs, det_legacy_bytes) = measure_allocs(|| {
        for _ in 0..DET_PAGES {
            let t = legacy_preprocess_det(&frame, 960);
            std::hint::black_box(&t);
        }
    });

    let ((), det_opt_allocs, det_opt_bytes) = measure_allocs(|| {
        let mut reused_buf = Vec::new();
        for _ in 0..DET_PAGES {
            let dims = preprocess_det_into(&frame, 960, &mut reused_buf);
            std::hint::black_box((dims, reused_buf.as_slice()));
        }
    });

    let mut det_legacy_samples = Vec::with_capacity(5);
    for run in 0..6 {
        let t0 = Instant::now();
        for _ in 0..DET_PAGES {
            let t = legacy_preprocess_det(&frame, 960);
            std::hint::black_box(&t);
        }
        if run > 0 {
            det_legacy_samples.push(t0.elapsed().as_secs_f64() / (DET_PAGES as f64));
        }
    }

    let mut det_opt_samples = Vec::with_capacity(5);
    for run in 0..6 {
        let mut reused_buf = Vec::new();
        let t0 = Instant::now();
        for _ in 0..DET_PAGES {
            let dims = preprocess_det_into(&frame, 960, &mut reused_buf);
            std::hint::black_box((dims, reused_buf.as_slice()));
        }
        if run > 0 {
            det_opt_samples.push(t0.elapsed().as_secs_f64() / (DET_PAGES as f64));
        }
    }

    let det_legacy_ms = median_ms(&mut det_legacy_samples);
    let det_opt_ms = median_ms(&mut det_opt_samples);
    println!(
        "[bench] preprocess_det (960x960 no-resize, {DET_PAGES} pages): before={det_legacy_ms:.3} ms/page (allocs={det_legacy_allocs}, MiB={:.2}) -> after={det_opt_ms:.3} ms/page (allocs={det_opt_allocs}, MiB={:.2}), speedup={:.2}x",
        det_legacy_bytes as f64 / (1024.0 * 1024.0),
        det_opt_bytes as f64 / (1024.0 * 1024.0),
        det_legacy_ms / det_opt_ms
    );
}

#[test]
#[ignore = "release benchmark: cargo test --release -p ads-extractor-ocr --test perf_ocr_bench -- --ignored --nocapture --test-threads=1"]
#[allow(clippy::cast_precision_loss)]
fn bench_1000_crop_rec_tensor_preparation() {
    let mut scan_page = RgbImage::new(1600, 2200);
    for (idx, px) in scan_page.pixels_mut().enumerate() {
        let v = if (idx % 17) < 4 { 15u8 } else { 248u8 };
        *px = Rgb([v, v, v]);
    }
    let col_widths = [64u32, 96, 120, 144, 96, 120, 80, 160, 120, 96];
    let mut boxes = Vec::with_capacity(1_000);
    for row in 0..100u32 {
        let y0 = 10 + row * 21;
        let mut x0 = 16u32;
        for &cw in &col_widths {
            boxes.push(TextBox {
                x0,
                y0,
                x1: x0 + cw,
                y1: y0 + 18,
            });
            x0 += cw + 12;
        }
    }
    assert_eq!(boxes.len(), 1_000);

    let (sum_legacy, crops_legacy_allocs, crops_legacy_bytes) =
        measure_allocs(|| legacy_prepare_1000_crops(&scan_page, &boxes));
    let (sum_opt, crops_opt_allocs, crops_opt_bytes) =
        measure_allocs(|| optimized_prepare_1000_crops(&scan_page, &boxes));
    assert!(
        (sum_legacy - sum_opt).abs() < 1e-2,
        "checksum sanity mismatch: {sum_legacy} vs {sum_opt}"
    );

    let mut crop_legacy_samples = Vec::with_capacity(5);
    for run in 0..6 {
        let t0 = Instant::now();
        let s = legacy_prepare_1000_crops(&scan_page, &boxes);
        std::hint::black_box(s);
        if run > 0 {
            crop_legacy_samples.push(t0.elapsed().as_secs_f64());
        }
    }

    let mut crop_opt_samples = Vec::with_capacity(5);
    for run in 0..6 {
        let t0 = Instant::now();
        let s = optimized_prepare_1000_crops(&scan_page, &boxes);
        std::hint::black_box(s);
        if run > 0 {
            crop_opt_samples.push(t0.elapsed().as_secs_f64());
        }
    }

    let crop_legacy_ms = median_ms(&mut crop_legacy_samples);
    let crop_opt_ms = median_ms(&mut crop_opt_samples);
    println!(
        "[bench] 1000-crop rec tensor prep (1600x2200 page): before={crop_legacy_ms:.3} ms/page (allocs={crops_legacy_allocs}, MiB={:.2}) -> after={crop_opt_ms:.3} ms/page (allocs={crops_opt_allocs}, MiB={:.2}), speedup={:.2}x",
        crops_legacy_bytes as f64 / (1024.0 * 1024.0),
        crops_opt_bytes as f64 / (1024.0 * 1024.0),
        crop_legacy_ms / crop_opt_ms
    );
}
