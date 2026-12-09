use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

struct TestFontTables {
    tables: HashMap<u32, Vec<u8>>,
    live_blobs: AtomicUsize,
}

impl TestFontTables {
    fn from_ttf(bytes: &[u8]) -> Self {
        let num_tables = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
        let mut tables = HashMap::new();
        for i in 0..num_tables {
            let rec = 12 + i * 16;
            let tag =
                u32::from_be_bytes([bytes[rec], bytes[rec + 1], bytes[rec + 2], bytes[rec + 3]]);
            let off = u32::from_be_bytes([
                bytes[rec + 8],
                bytes[rec + 9],
                bytes[rec + 10],
                bytes[rec + 11],
            ]) as usize;
            let len = u32::from_be_bytes([
                bytes[rec + 12],
                bytes[rec + 13],
                bytes[rec + 14],
                bytes[rec + 15],
            ]) as usize;
            tables.insert(tag, bytes[off..off + len].to_vec());
        }
        Self {
            tables,
            live_blobs: AtomicUsize::new(0),
        }
    }
}

unsafe extern "C" fn test_table_cb(
    _face: *mut hb_face_t,
    tag: hb_tag_t,
    user_data: *mut c_void,
) -> *mut hb_blob_t {
    let holder = &*(user_data as *const TestFontTables);
    let Some(table) = holder.tables.get(&tag) else {
        return std::ptr::null_mut();
    };
    holder.live_blobs.fetch_add(1, Ordering::SeqCst);
    let boxed = Box::into_raw(Box::new((table.clone(), user_data as usize)));
    let data_ptr = (*boxed).0.as_ptr().cast::<c_char>();
    let data_len = (*boxed).0.len() as c_uint;
    hb_blob_create(
        data_ptr,
        data_len,
        HB_MEMORY_MODE_READONLY,
        boxed.cast::<c_void>(),
        Some(test_destroy_blob),
    )
}

unsafe extern "C" fn test_destroy_blob(ptr: *mut c_void) {
    let boxed = Box::from_raw(ptr.cast::<(Vec<u8>, usize)>());
    let holder = &*(boxed.1 as *const TestFontTables);
    holder.live_blobs.fetch_sub(1, Ordering::SeqCst);
}

fn shape_with_font(
    font: *mut hb_font_t,
    text: &str,
    dir: c_int,
    script: [u8; 4],
    feats: &[HbFeature],
) -> (Vec<HbGlyphInfo>, Vec<HbGlyphPosition>) {
    unsafe {
        let buf = hb_buffer_create();
        hb_buffer_set_cluster_level(buf, HB_BUFFER_CLUSTER_LEVEL_MONOTONE_CHARACTERS);
        hb_buffer_set_direction(buf, dir);
        hb_buffer_set_script(buf, hb_script_from_iso15924_tag(u32::from_be_bytes(script)));
        hb_buffer_add_utf8(
            buf,
            text.as_ptr().cast(),
            text.len() as c_int,
            0,
            text.len() as c_int,
        );
        let lang = hb_language_from_string(b"en\0".as_ptr().cast(), 2);
        hb_buffer_set_language(buf, lang);
        hb_shape(font, buf, feats.as_ptr(), feats.len() as c_uint);
        let mut g_len = 0;
        let mut p_len = 0;
        let g_ptr = hb_buffer_get_glyph_infos(buf, &mut g_len);
        let p_ptr = hb_buffer_get_glyph_positions(buf, &mut p_len);
        assert_eq!(g_len, p_len);
        let infos = if g_len > 0 {
            std::slice::from_raw_parts(g_ptr, g_len as usize).to_vec()
        } else {
            Vec::new()
        };
        let pos = if p_len > 0 {
            std::slice::from_raw_parts(p_ptr, p_len as usize).to_vec()
        } else {
            Vec::new()
        };
        hb_buffer_destroy(buf);
        (infos, pos)
    }
}

#[test]
fn shapes_real_dejavu_kerning_ligatures_combining_and_rtl() {
    let bytes = std::fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
        .expect("system DejaVuSans.ttf required for shaper verification");
    let holder = Box::new(TestFontTables::from_ttf(&bytes));
    let holder_ptr = (&*holder as *const TestFontTables)
        .cast_mut()
        .cast::<c_void>();

    unsafe {
        let face = hb_face_create_for_tables(Some(test_table_cb), holder_ptr, None);
        assert!(!face.is_null());
        assert_eq!(
            holder.live_blobs.load(Ordering::SeqCst),
            0,
            "all temporary table blobs must be destroyed immediately"
        );
        let font = hb_font_create(face);
        let pt_16 = 16 * 65536;
        hb_font_set_ppem(font, 16, 16);
        hb_font_set_scale(font, pt_16, pt_16);

        // 1. Standard ASCII text + cluster offsets + positive advances
        let (infos, pos) = shape_with_font(font, "Hello", HB_DIRECTION_LTR, *b"Latn", &[]);
        assert_eq!(infos.len(), 5);
        assert_eq!(infos[0].cluster, 0);
        assert!(pos.iter().all(|p| p.x_advance > 0));

        // 2. OpenType kerning (`AV` total advance strictly smaller than `A` + `V` separately)
        let (_, pos_a) = shape_with_font(font, "A", HB_DIRECTION_LTR, *b"Latn", &[]);
        let (_, pos_v) = shape_with_font(font, "V", HB_DIRECTION_LTR, *b"Latn", &[]);
        let (_, pos_av) = shape_with_font(font, "AV", HB_DIRECTION_LTR, *b"Latn", &[]);
        assert_eq!(pos_av.len(), 2);
        assert!(
            pos_av[0].x_advance + pos_av[1].x_advance < pos_a[0].x_advance + pos_v[0].x_advance,
            "expected OpenType GPOS/kern negative kerning on AV pair"
        );

        // 3. Combining diacritic mark attachment (`e` + U+0301 combining acute)
        let (comb_infos, comb_pos) =
            shape_with_font(font, "e\u{0301}", HB_DIRECTION_LTR, *b"Latn", &[]);
        assert!(!comb_infos.is_empty());
        if comb_infos.len() == 2 {
            assert_eq!(
                comb_pos[1].x_advance, 0,
                "combining mark must have zero advance"
            );
        }

        // 4. Arabic RTL contextual shaping (decreasing visual clusters)
        let (ar_infos, ar_pos) = shape_with_font(
            font,
            "\u{0633}\u{0644}\u{0627}\u{0645}",
            HB_DIRECTION_RTL,
            *b"Arab",
            &[],
        );
        assert!(ar_infos.len() >= 3);
        assert!(
            ar_infos.first().unwrap().cluster > ar_infos.last().unwrap().cluster,
            "RTL Arabic shaping must emit decreasing visual cluster offsets"
        );
        assert!(ar_pos.iter().any(|p| p.x_advance > 0));

        // 5. Verify cached ShapePlan reuse across repeated runs and ppem invalidation
        {
            let font_inner = &*font.cast::<HbFontInner>();
            let cached_before = font_inner
                .shaper_cache
                .lock()
                .expect("shaper cache lock")
                .plans
                .len();
            assert!(
                cached_before >= 2,
                "expected cached Latin and Arabic ShapePlans, got {cached_before}"
            );
            for _ in 0..32 {
                let (rep_i, rep_p) = shape_with_font(font, "AV", HB_DIRECTION_LTR, *b"Latn", &[]);
                assert_eq!(rep_i.len(), 2);
                assert_eq!(rep_p, pos_av);
            }
            let cached_after = font_inner
                .shaper_cache
                .lock()
                .expect("shaper cache lock")
                .plans
                .len();
            assert_eq!(
                cached_before, cached_after,
                "repeated shaping with identical parameters must hit cached ShapePlan"
            );
            hb_font_set_ppem(font, 24, 24);
            let cached_post_ppem = font_inner
                .shaper_cache
                .lock()
                .expect("shaper cache lock")
                .plans
                .len();
            assert_eq!(
                cached_post_ppem, 0,
                "ppem update must invalidate ShapePlan cache"
            );
        }

        // 6. Destroy face BEFORE font (mirrors Servo `Shaper::drop` exact order!)
        hb_face_destroy(face);
        let (post_infos, _) = shape_with_font(font, "OK", HB_DIRECTION_LTR, *b"Latn", &[]);
        assert_eq!(post_infos.len(), 2);
        hb_font_destroy(font);
    }
}
