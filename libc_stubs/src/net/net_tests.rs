#[cfg(test)]
mod tests {
    use crate::net::*;

    #[test]
    fn test_find_case_insensitive() {
        assert_eq!(find_case_insensitive(b"Hello World", b"world"), Some(6));
        assert_eq!(
            find_case_insensitive(b"<LINK REL=\"stylesheet\">", b"<link"),
            Some(0)
        );
        assert_eq!(
            find_case_insensitive(b"<div class=\"foo\">", b"class"),
            Some(5)
        );
        assert_eq!(find_case_insensitive(b"abc", b"abcd"), None);
    }

    #[test]
    fn test_extract_attribute() {
        let tag1 = b"<link rel=\"stylesheet\" href=\"/w/load.php?lang=en\">";
        assert_eq!(extract_attribute(tag1, b"rel"), Some(&b"stylesheet"[..]));
        assert_eq!(
            extract_attribute(tag1, b"href"),
            Some(&b"/w/load.php?lang=en"[..])
        );

        let tag2 = b"<link href='style.css' rel='stylesheet' />";
        assert_eq!(extract_attribute(tag2, b"rel"), Some(&b"stylesheet"[..]));
        assert_eq!(extract_attribute(tag2, b"href"), Some(&b"style.css"[..]));

        let tag3 = b"<link rel=stylesheet href=/app.css>";
        assert_eq!(extract_attribute(tag3, b"rel"), Some(&b"stylesheet"[..]));
        assert_eq!(extract_attribute(tag3, b"href"), Some(&b"/app.css"[..]));
    }

    #[test]
    fn test_decode_html_entities() {
        let input = b"/w/load.php?lang=en&amp;modules=ext.search&amp;skin=vector-2022";
        let mut out = [0u8; 128];
        let len = decode_html_entities(input, &mut out);
        assert_eq!(
            &out[..len],
            b"/w/load.php?lang=en&modules=ext.search&skin=vector-2022"
        );

        let input2 = b"&quot;Hello&quot; &amp; &lt;World&gt; &apos;test&#38;&#x26;";
        let len2 = decode_html_entities(input2, &mut out);
        assert_eq!(&out[..len2], b"\"Hello\" & <World> 'test&&");
    }

    #[test]
    fn test_resolve_relative_url() {
        let base = b"https://docs.example.org/w/index.php?search=code+a+kernel";
        let mut out = [0u8; 256];

        let len1 = resolve_relative_url(base, b"/w/load.php?lang=en", &mut out);
        assert_eq!(&out[..len1], b"https://docs.example.org/w/load.php?lang=en");

        let len2 = resolve_relative_url(base, b"//cdn.example.org/style.css", &mut out);
        assert_eq!(&out[..len2], b"https://cdn.example.org/style.css");

        let len3 = resolve_relative_url(base, b"https://example.com/other.css", &mut out);
        assert_eq!(&out[..len3], b"https://example.com/other.css");

        let base_dir = b"https://example.com/foo/bar/page.html";
        let len4 = resolve_relative_url(base_dir, b"sub.css", &mut out);
        assert_eq!(&out[..len4], b"https://example.com/foo/bar/sub.css");
    }

    #[test]
    fn test_script_tag_attribute_extraction() {
        let tag = b"<script src=\"/static/app.js\" type=\"text/javascript\"></script>";
        assert_eq!(extract_attribute(tag, b"src"), Some(&b"/static/app.js"[..]));
        assert_eq!(
            extract_attribute(tag, b"type"),
            Some(&b"text/javascript"[..])
        );
    }

    #[test]
    fn test_base64_encode() {
        let mut out = [0u8; 64];

        let len0 = base64_encode(b"", &mut out);
        assert_eq!(len0, 0);

        let len1 = base64_encode(b"M", &mut out);
        assert_eq!(&out[..len1], b"TQ==");

        let len2 = base64_encode(b"Ma", &mut out);
        assert_eq!(&out[..len2], b"TWE=");

        let len3 = base64_encode(b"Man", &mut out);
        assert_eq!(&out[..len3], b"TWFu");

        let len4 = base64_encode(b"Hello, World!", &mut out);
        assert_eq!(&out[..len4], b"SGVsbG8sIFdvcmxkIQ==");
    }

    #[test]
    fn test_guess_mime_type() {
        assert_eq!(
            guess_mime_type(b"test.png", b"\x89PNG\r\n\x1a\n..."),
            b"image/png"
        );
        assert_eq!(
            guess_mime_type(b"test.jpg", b"\xff\xd8\xff..."),
            b"image/jpeg"
        );
        assert_eq!(
            guess_mime_type(b"test.svg", b"<svg xmlns=..."),
            b"image/svg+xml"
        );
        assert_eq!(guess_mime_type(b"icon.ico", b"some data"), b"image/x-icon");
        assert_eq!(guess_mime_type(b"img.webp", b"RIFF....WEBP"), b"image/webp");
    }

    #[test]
    fn test_extract_attribute_span() {
        let tag = b"<img src=\"/images/logo.png\" width=\"200\" />";
        let span = extract_attribute_span(tag, b"src");
        assert!(span.is_some());
        let (attr_start, attr_end, val_start, val_end) = span.unwrap();
        assert_eq!(&tag[attr_start..attr_end], b"src=\"/images/logo.png\"");
        assert_eq!(&tag[val_start..val_end], b"/images/logo.png");
    }

    #[test]
    fn test_asset_cache_lru() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            reset_asset_cache();

            // Insert 16 items
            for i in 0..16 {
                let mut url = [0u8; 16];
                url[0] = b'u';
                url[1] = b'0' + (i as u8);
                let u_slice = &url[..2];

                let mut data = [0u8; 8];
                data[0] = i as u8;
                let d_slice = &data[..1];

                asset_cache_insert(u_slice, d_slice);
            }

            // Verify all 16 are in cache
            for i in 0..16 {
                let mut url = [0u8; 16];
                url[0] = b'u';
                url[1] = b'0' + (i as u8);
                let u_slice = &url[..2];

                let hit = asset_cache_lookup(u_slice);
                assert!(hit.is_some(), "URL u{} should be in cache", i);
                let (ptr, len) = hit.unwrap();
                assert_eq!(len, 1);
                assert_eq!(*ptr, i as u8);
            }

            // Access u0 to make it recently used
            assert!(asset_cache_lookup(b"u0").is_some());

            // Insert 17th item "uX" -> should evict the LRU item (u1)
            asset_cache_insert(b"uX", b"X");

            // u0 should still be in cache
            assert!(asset_cache_lookup(b"u0").is_some());
            // uX should be in cache
            assert!(asset_cache_lookup(b"uX").is_some());
            // u1 should have been evicted
            assert!(asset_cache_lookup(b"u1").is_none());
        }
    }

    #[test]
    fn test_inline_html_images_from_cache() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            reset_asset_cache();

            let dummy_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
            let img_url = b"https://example.com/logo.png";
            asset_cache_insert(img_url, dummy_png);

            let html_in = b"<!DOCTYPE html><html><head></head><body><img src=\"/logo.png\" alt=\"Logo\"></body></html>";
            let mut out = [0u8; 1024];
            let out_len = inline_html_subresources(
                b"https://example.com/",
                html_in,
                out.as_mut_ptr(),
                out.len(),
            );
            let out_slice = &out[..out_len];

            // Verify data URI was generated
            assert!(find_case_insensitive(out_slice, b"src=\"data:image/png;base64,").is_some());
            assert!(find_case_insensitive(out_slice, b"alt=\"Logo\"").is_some());
        }
    }

    #[test]
    fn test_asset_cache_20_insertions_lru_eviction() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            reset_asset_cache();

            // Insert 20 distinct URLs with distinct payloads
            let mut urls: [[u8; 16]; 20] = [[0u8; 16]; 20];
            let mut payloads: [[u8; 32]; 20] = [[0u8; 32]; 20];
            for i in 0..20 {
                urls[i][0] = b'u';
                urls[i][1] = b'r';
                urls[i][2] = b'l';
                urls[i][3] = b'_';
                urls[i][4] = b'0' + (i / 10) as u8;
                urls[i][5] = b'0' + (i % 10) as u8;

                for (j, slot) in payloads[i].iter_mut().enumerate() {
                    *slot = (i * 10 + j) as u8;
                }

                asset_cache_insert(&urls[i][..6], &payloads[i][..16]);
            }

            // Verify capacity: oldest 4 entries (url_00..url_03) MUST be evicted
            for (i, url_entry) in urls.iter().enumerate().take(4) {
                let hit = asset_cache_lookup(&url_entry[..6]);
                assert!(hit.is_none(), "Oldest entry url_{:02} should be evicted", i);
            }

            // Verify that entries 4..20 (16 entries) are ALL present and content matches
            for i in 4..20 {
                let hit = asset_cache_lookup(&urls[i][..6]);
                assert!(hit.is_some(), "Entry url_{:02} should be in cache", i);
                let (ptr, len) = hit.unwrap();
                assert_eq!(len, 16, "Entry url_{:02} length must be 16", i);
                let slice = core::slice::from_raw_parts(ptr, len);
                assert_eq!(
                    slice,
                    &payloads[i][..16],
                    "Entry url_{:02} data mismatch",
                    i
                );
            }

            // Touch entries 4 and 5 (making them most-recently-used)
            assert!(asset_cache_lookup(&urls[4][..6]).is_some());
            assert!(asset_cache_lookup(&urls[5][..6]).is_some());

            // Insert 2 new entries
            asset_cache_insert(b"new_01", b"payload_new_01");
            asset_cache_insert(b"new_02", b"payload_new_02");

            // Since entries 4 and 5 were touched, entries 6 and 7 (now oldest) must be evicted!
            assert!(
                asset_cache_lookup(&urls[6][..6]).is_none(),
                "url_06 should be evicted"
            );
            assert!(
                asset_cache_lookup(&urls[7][..6]).is_none(),
                "url_07 should be evicted"
            );

            // But touched entries 4 and 5 must STILL be present
            assert!(
                asset_cache_lookup(&urls[4][..6]).is_some(),
                "url_04 should remain cached"
            );
            assert!(
                asset_cache_lookup(&urls[5][..6]).is_some(),
                "url_05 should remain cached"
            );
            assert!(asset_cache_lookup(b"new_01").is_some());
            assert!(asset_cache_lookup(b"new_02").is_some());

            // Test boundary cases: empty URL, empty data, oversized URL, oversized data
            asset_cache_insert(b"", b"data"); // empty URL
            assert!(asset_cache_lookup(b"").is_none());

            let oversized_url = [b'a'; 300];
            asset_cache_insert(&oversized_url, b"data"); // oversized URL > 256
            assert!(asset_cache_lookup(&oversized_url).is_none());

            let oversized_data = [b'd'; ASSET_CACHE_ENTRY_MAX + 1];
            asset_cache_insert(b"oversized_key", &oversized_data); // oversized data > 256KB
            assert!(asset_cache_lookup(b"oversized_key").is_none());
        }
    }

    #[test]
    fn test_image_and_svg_inlining_adversarial() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            reset_asset_cache();

            // 1. Vector SVG inlining with <svg> payload
            let svg_data = b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"100\"><circle cx=\"50\" cy=\"50\" r=\"40\" fill=\"green\"/></svg>";
            asset_cache_insert(b"https://example.com/icons/gear.svg", svg_data);

            let html_svg = b"<html><body><img src=\"/icons/gear.svg\" class=\"icon\"><image href=\"/icons/gear.svg\" width=\"100\"/><image xlink:href=\"/icons/gear.svg\"/></body></html>";
            let mut out = [0u8; 2048];
            let out_len = inline_html_subresources(
                b"https://example.com/",
                html_svg,
                out.as_mut_ptr(),
                out.len(),
            );
            let out_slice = &out[..out_len];

            // Verify <img src="data:image/svg+xml;base64,..."> was generated
            assert!(
                find_case_insensitive(out_slice, b"src=\"data:image/svg+xml;base64,").is_some()
            );
            // Verify <image href="data:image/svg+xml;base64,..."> was generated
            assert!(
                find_case_insensitive(out_slice, b"href=\"data:image/svg+xml;base64,").is_some()
            );

            // 2. JPEG and GIF MIME type inlining
            let jpeg_header =
                b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00\x60\x00\x60\x00\x00\xff\xdb";
            asset_cache_insert(b"https://example.com/banner.jpg", jpeg_header);

            let gif_header = b"GIF89a\x01\x00\x01\x00\x80\x00\x00";
            asset_cache_insert(b"https://example.com/loader.gif", gif_header);

            let html_multi = b"<!DOCTYPE html><html><body><div><img src=\"/banner.jpg\"><img src=\"/loader.gif\"></div></body></html>";
            let mut out2 = [0u8; 2048];
            let out_len2 = inline_html_subresources(
                b"https://example.com/",
                html_multi,
                out2.as_mut_ptr(),
                out2.len(),
            );
            let out_slice2 = &out2[..out_len2];

            assert!(find_case_insensitive(out_slice2, b"src=\"data:image/jpeg;base64,").is_some());
            assert!(find_case_insensitive(out_slice2, b"src=\"data:image/gif;base64,").is_some());

            // 3. Pre-existing data URIs must NOT be double-encoded or mangled
            let html_existing = b"<!DOCTYPE html><html><body><img src=\"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==\" alt=\"Existing\"></body></html>";
            let mut out3 = [0u8; 1024];
            let out_len3 = inline_html_subresources(
                b"https://example.com/",
                html_existing,
                out3.as_mut_ptr(),
                out3.len(),
            );
            let out_slice3 = &out3[..out_len3];
            assert!(find_case_insensitive(
                out_slice3,
                b"src=\"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==\""
            )
            .is_some());

            // 4. Entity decoding in URLs
            let html_entity = b"<img src=\"/banner.jpg?size=large&amp;v=2\">";
            // banner.jpg base URL will resolve without &amp; mangling
            let mut out4 = [0u8; 1024];
            let out_len4 = inline_html_subresources(
                b"https://example.com/",
                html_entity,
                out4.as_mut_ptr(),
                out4.len(),
            );
            assert!(out_len4 > 0);

            // 5. Malformed tags handle cleanly without panic
            let html_malformed = b"<img <image <img src= <img src=\"";
            let mut out5 = [0u8; 1024];
            let out_len5 = inline_html_subresources(
                b"https://example.com/",
                html_malformed,
                out5.as_mut_ptr(),
                out5.len(),
            );
            assert_eq!(out_len5, html_malformed.len());
        }
    }

    #[test]
    fn test_exfat_asset_loading_real_and_missing() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            // Set up mock ExFAT file
            let logo_svg = b"<svg><circle r=\"10\"/></svg>";
            crate::test_mocks::set_mock_exfat_file(b"exfat_logo.svg", logo_svg);

            let mut out = [0u8; 256];

            // 1. Reading existing ExFAT asset returns positive length and exact content
            let n =
                try_read_exfat_asset(b"file:///disk/exfat_logo.svg", out.as_mut_ptr(), out.len());
            assert_eq!(n, logo_svg.len());
            assert_eq!(&out[..n], logo_svg);

            // With exfat:// prefix
            let n2 = try_read_exfat_asset(b"exfat://exfat_logo.svg", out.as_mut_ptr(), out.len());
            assert_eq!(n2, logo_svg.len());
            assert_eq!(&out[..n2], logo_svg);

            // 2. Reading non-existent asset safely returns 0, does not crash
            let mut out_missing = [0u8; 256];
            let n_missing = try_read_exfat_asset(
                b"file:///disk/missing_icon.png",
                out_missing.as_mut_ptr(),
                out_missing.len(),
            );
            assert_eq!(n_missing, 0, "Non-existent file must return 0 bytes");

            // 3. Null / zero length safety
            let n_null = try_read_exfat_asset(b"", out.as_mut_ptr(), out.len());
            assert_eq!(n_null, 0);

            crate::test_mocks::clear_mock_exfat_file();
        }
    }

    #[test]
    fn test_asset_cache_exfat_subresource_integration_stress() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            reset_asset_cache();
            crate::test_mocks::clear_mock_exfat_file();

            // 1. In-place update of existing cache key
            asset_cache_insert(b"https://example.com/data.json", b"{\"version\": 1}");
            let hit1 = asset_cache_lookup(b"https://example.com/data.json");
            assert!(hit1.is_some());
            let (ptr1, len1) = hit1.unwrap();
            assert_eq!(core::slice::from_raw_parts(ptr1, len1), b"{\"version\": 1}");

            // Update with version 2
            asset_cache_insert(b"https://example.com/data.json", b"{\"version\": 2}");
            let hit2 = asset_cache_lookup(b"https://example.com/data.json");
            assert!(hit2.is_some());
            let (ptr2, len2) = hit2.unwrap();
            assert_eq!(core::slice::from_raw_parts(ptr2, len2), b"{\"version\": 2}");

            // 2. Integrated ExFAT fetch into cache
            let mock_asset = b"/* Custom CSS */ body { background: #000; }";
            crate::test_mocks::set_mock_exfat_file(b"custom.css", mock_asset);

            let mut out = [0u8; 512];
            // First fetch: misses cache, loads from ExFAT, inserts into LRU cache
            let n1 =
                fetch_or_cache_subresource(b"file:///disk/custom.css", out.as_mut_ptr(), out.len());
            assert_eq!(n1, mock_asset.len());
            assert_eq!(&out[..n1], mock_asset);

            let exfat_calls_after_first = crate::test_mocks::MOCK_EXFAT_FIND_COUNT;
            assert!(
                exfat_calls_after_first > 0,
                "ExFAT should have been queried on first fetch"
            );

            // Second fetch: should HIT in-memory cache directly without querying ExFAT again
            let mut out2 = [0u8; 512];
            let n2 = fetch_or_cache_subresource(
                b"file:///disk/custom.css",
                out2.as_mut_ptr(),
                out2.len(),
            );
            assert_eq!(n2, mock_asset.len());
            assert_eq!(&out2[..n2], mock_asset);

            let exfat_calls_after_second = crate::test_mocks::MOCK_EXFAT_FIND_COUNT;
            assert_eq!(
                exfat_calls_after_second, exfat_calls_after_first,
                "Subsequent fetch must be served by LRU cache without redundant ExFAT query"
            );

            // 3. Differential hash properties: ensure distinct URLs produce distinct hashes
            let h1 = compute_url_hash(b"https://example.com/a");
            let h2 = compute_url_hash(b"https://example.com/b");
            let h3 = compute_url_hash(b"https://example.com/a/");
            assert_ne!(h1, h2);
            assert_ne!(h1, h3);

            crate::test_mocks::clear_mock_exfat_file();
        }
    }

    #[test]
    fn test_decode_chunked_body_standard_and_adversarial() {
        // Standard chunked payload: "Docs" (4 bytes), "Index" (5 bytes), terminal 0 chunk
        let raw = b"4\r\nDocs\r\n5\r\nIndex\r\n0\r\n\r\n";
        let mut out = [0u8; 64];
        let n = decode_chunked_body(raw, &mut out);
        assert_eq!(n, 9);
        assert_eq!(&out[..n], b"DocsIndex");

        // Chunk with extension: "4;ext=foo\r\nDocs\r\n0\r\n\r\n"
        let raw_ext = b"4;ext=token;param=123\r\nDocs\r\n0\r\n\r\n";
        let mut out_ext = [0u8; 64];
        let n_ext = decode_chunked_body(raw_ext, &mut out_ext);
        assert_eq!(n_ext, 4);
        assert_eq!(&out_ext[..n_ext], b"Docs");

        // Multi-line hex chunks with uppercase hex: 1A = 26 bytes
        let raw_hex = b"1a\r\nabcdefghijklmnopqrstuvwxyz\r\n0\r\n\r\n";
        let mut out_hex = [0u8; 64];
        let n_hex = decode_chunked_body(raw_hex, &mut out_hex);
        assert_eq!(n_hex, 26);
        assert_eq!(&out_hex[..n_hex], b"abcdefghijklmnopqrstuvwxyz");

        // Adversarial: truncated payload or missing `0\r\n\r\n` terminator is rejected (returns 0).
        let mut out_trunc = [0u8; 64];
        assert_eq!(decode_chunked_body(b"10\r\nshort", &mut out_trunc), 0);
        assert_eq!(
            decode_chunked_body(b"5\r\nhello\r\n0\r\n", &mut out_trunc),
            0
        );
        assert_eq!(decode_chunked_body(b"5\r\nhello\r\n", &mut out_trunc), 0);

        // Adversarial: empty input
        let mut out_empty = [0u8; 16];
        assert_eq!(decode_chunked_body(b"", &mut out_empty), 0);

        // Adversarial: invalid hex
        let mut out_inv = [0u8; 16];
        assert_eq!(decode_chunked_body(b"ZZ\r\nhello\r\n", &mut out_inv), 0);
    }

    #[test]
    fn test_handle_response_headers_chunked_and_redirect() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            // 1. 200 OK with chunked encoding
            let headers_chunked = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nTransfer-Encoding: chunked\r\nContent-Type: text/html\r\n\r\n";
            handle_response_headers_for_origin(
                headers_chunked.as_ptr(),
                headers_chunked.len(),
                b"example.com",
                b"/",
                false,
            );
            assert_eq!(core::ptr::read(&raw const RESPONSE_STATUS_CODE), 200);
            assert!(RESPONSE_IS_CHUNKED);
            assert_eq!(core::ptr::read(&raw const RESPONSE_REDIRECT_LEN), 0);

            // 2. 301 Redirect with Location header
            let headers_redirect = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://example.com/dest\r\nContent-Length: 0\r\n\r\n";
            handle_response_headers_for_origin(
                headers_redirect.as_ptr(),
                headers_redirect.len(),
                b"example.com",
                b"/",
                false,
            );
            assert_eq!(core::ptr::read(&raw const RESPONSE_STATUS_CODE), 301);
            assert!(!RESPONSE_IS_CHUNKED);
            assert_eq!(
                &RESPONSE_REDIRECT_URL[..RESPONSE_REDIRECT_LEN],
                b"https://example.com/dest"
            );

            // 3. 302 Found with whitespace in Location
            let headers_302 = b"HTTP/1.0 302 Found\r\nLocation:   /relative/path   \r\n\r\n";
            handle_response_headers_for_origin(
                headers_302.as_ptr(),
                headers_302.len(),
                b"example.com",
                b"/",
                false,
            );
            assert_eq!(core::ptr::read(&raw const RESPONSE_STATUS_CODE), 302);
            assert_eq!(
                &RESPONSE_REDIRECT_URL[..RESPONSE_REDIRECT_LEN],
                b"/relative/path"
            );
        }
    }

    #[test]
    fn test_inline_css_urls_relative_and_data_uris() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            reset_asset_cache();
            crate::test_mocks::set_mock_exfat_file(b"bg.png", b"\x89PNG\r\n\x1a\nsample_data");

            let css = b"body { background: url('bg.png'); color: #333; } .icon { background-image: url(\"data:image/gif;base64,R0lGODlh\"); }";
            let mut out = [0u8; 1024];
            let n = inline_css_urls(b"file:///disk/style/", css, &mut out);
            assert!(n > 0);

            let out_str = core::str::from_utf8(&out[..n]).unwrap();
            // Relative bg.png under local file:// scheme converts to data URI
            assert!(out_str.contains("url(\"data:image/png;base64,"));
            // Pre-existing data URI should be preserved
            assert!(out_str.contains("url(\"data:image/gif;base64,R0lGODlh\")"));

            // Remote https:// stylesheet must NEVER read local ExFAT bg.png
            reset_asset_cache();
            let n_remote = inline_css_urls(b"https://example.com/style/", css, &mut out);
            let remote_str = core::str::from_utf8(&out[..n_remote]).unwrap();
            assert!(!remote_str.contains("url(\"data:image/png;base64,"));
            assert!(remote_str.contains("url(\"https://example.com/style/bg.png\")"));

            crate::test_mocks::clear_mock_exfat_file();
        }
    }

    #[test]
    fn test_inline_html_subresources_page1() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            let html = b"<!DOCTYPE html>\n<html>\n<head>\n  <title>Page One</title>\n  <style>\n    body { font-family: sans-serif; background: #0f172a; color: #38bdf8; padding: 40px; margin: 0; }\n    .card { background: #1e293b; padding: 30px; border-radius: 8px; border: 2px solid #0284c7; }\n    h1 { color: #38bdf8; margin-top: 0; }\n  </style>\n</head>\n<body>\n  <div class=\"card\">\n    <h1>Page 1: Origin Portal</h1>\n    <p>Press Tab/F6 to focus address bar, type new URL, and press Enter!</p>\n  </div>\n</body>\n</html>";
            let mut out = [0u8; 2048];
            let n = inline_html_subresources(
                b"http://10.0.2.2:18085/page1.html",
                html,
                out.as_mut_ptr(),
                out.len(),
            );
            assert!(n > 0);
            let s = core::str::from_utf8(&out[..n]).unwrap();
            assert!(s.contains("<base href=\"http://10.0.2.2:18085/page1.html\">"));
            assert!(s.contains("<style"));
            assert!(s.contains("</style>"));
        }
    }

    #[test]
    fn test_format_kernel_status_json_live_cpuid_and_arena() {
        let _guard = crate::test_mocks::lock_test();
        let mut buf = [0u8; 2048];
        let n = unsafe { format_kernel_status_json(&mut buf) };
        assert!(n > 0);
        let json_str = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(json_str.starts_with("{\"arena_used_bytes\":"));
        assert!(json_str.ends_with('}'));
        assert!(json_str.contains("\"arena_total_bytes\":"));
        assert!(json_str.contains("\"alloc_calls\":"));
        assert!(json_str.contains("\"ticks\":"));
        assert!(json_str.contains("\"cpu_cores\":"));
        assert!(json_str.contains("\"cpu_vendor\":\""));
        assert!(json_str.contains("\"cpu_model\":\""));
        assert!(json_str.contains("\"cpu_features\":["));
        assert!(json_str.contains("\"processes\":[{\"pid\":"));
    }

    #[test]
    fn test_kernel_proc_spawn_state_kill_api_lifecycle() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            let mut buf = [0u8; 4096];
            let n1 = handle_kernel_api_path(
                b"/api/kernel/proc/spawn?name=calc.elf&app_id=app-calculator&mem_kb=8192&prio=1",
                &mut buf,
            )
            .expect("spawn route must match");
            let s1 = core::str::from_utf8(&buf[..n1]).unwrap();
            assert!(s1.contains("\"name\":\"calc.elf\",\"state\":\"RUNNING\""));
            assert!(s1.contains("\"memoryMb\":8"));

            // Extract spawned PID for calc.elf
            let calc_idx = s1.find("\"name\":\"calc.elf\"").unwrap();
            let prefix = &s1[..calc_idx];
            let pid_key = prefix.rfind("\"pid\":").unwrap();
            let pid_str: std::string::String = prefix[pid_key + 6..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            let calc_pid: u32 = pid_str.parse().unwrap();
            assert!(calc_pid >= 500);

            // Transition to SLEEPING
            let state_url =
                std::format!("/api/kernel/proc/state?pid={calc_pid}&state=SLEEPING&mem_kb=8192");
            let n2 = handle_kernel_api_path(state_url.as_bytes(), &mut buf)
                .expect("state route must match");
            let s2 = core::str::from_utf8(&buf[..n2]).unwrap();
            assert!(s2.contains("\"name\":\"calc.elf\",\"state\":\"SLEEPING\""));

            // Kill process
            let kill_url = std::format!("/api/kernel/proc/kill?pid={calc_pid}");
            let n3 = handle_kernel_api_path(kill_url.as_bytes(), &mut buf)
                .expect("kill route must match");
            let s3 = core::str::from_utf8(&buf[..n3]).unwrap();
            assert!(!s3.contains("\"name\":\"calc.elf\""));
        }
    }

    #[test]
    fn test_dns_cache_case_insensitive_lookup_and_ring_wrap() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            let docs_host = b"docs.example.org";
            let docs_ip: u32 = 198 | (51 << 8) | (100 << 16) | (42 << 24);
            dns_cache_insert(docs_host, docs_host.len(), docs_ip);

            assert_eq!(dns_cache_lookup(b"docs.example.org", 16), Some(docs_ip));
            assert_eq!(dns_cache_lookup(b"DOCS.EXAMPLE.ORG", 16), Some(docs_ip));
            assert_eq!(dns_cache_lookup(b"Docs.Example.Org", 16), Some(docs_ip));
            assert_eq!(resolve_hostname(b"docs.example.org", 16), docs_ip);

            // Localhost and literal IPv4 fast-paths
            let lo_ip: u32 = 127 | (1 << 24);
            assert_eq!(resolve_hostname(b"localhost", 9), lo_ip);
            let gw_ip: u32 = 10 | (2 << 16) | (2 << 24);
            assert_eq!(resolve_hostname(b"10.0.2.2", 8), gw_ip);

            // 16-entry ring wrap: inserting 18 distinct hosts evicts the first 2 and retains 2..18
            for i in 0..18u32 {
                let host = std::format!("ring-host-{i:02}.test");
                let ip = 0x0a00_0100u32 + i + 1;
                dns_cache_insert(host.as_bytes(), host.len(), ip);
            }
            for i in 0..2u32 {
                let host = std::format!("ring-host-{i:02}.test");
                assert_eq!(dns_cache_lookup(host.as_bytes(), host.len()), None);
            }
            for i in 2..18u32 {
                let host = std::format!("ring-host-{i:02}.test");
                let expected_ip = 0x0a00_0100u32 + i + 1;
                assert_eq!(
                    dns_cache_lookup(host.as_bytes(), host.len()),
                    Some(expected_ip)
                );
            }
        }
    }

    #[test]
    fn test_drain_socket_rx_buf_partial_and_coalesced_reads() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            let idx = 3usize;
            let payload = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nHello World!";
            SOCKET_RX_BUFS[idx][..payload.len()].copy_from_slice(payload);
            SOCKET_RX_HEADS[idx] = 0;
            SOCKET_RX_LENS[idx] = payload.len();
            kern_write_u32(MEM_SOCKET_RX_LEN + idx * 4, payload.len() as u32);

            let mut part1 = [0u8; 17];
            let n1 = drain_socket_rx_buf(idx, part1.as_mut_ptr(), part1.len());
            assert_eq!(n1, 17);
            assert_eq!(&part1, b"HTTP/1.1 200 OK\r\n");
            assert_eq!(SOCKET_RX_HEADS[idx], 17);
            assert_eq!(SOCKET_RX_LENS[idx], payload.len());
            assert_eq!(
                kern_read_u32(MEM_SOCKET_RX_LEN + idx * 4),
                (payload.len() - 17) as u32
            );

            let mut part2 = [0u8; 64];
            let n2 = drain_socket_rx_buf(idx, part2.as_mut_ptr(), part2.len());
            assert_eq!(n2, payload.len() - 17);
            assert_eq!(&part2[..n2], b"Content-Length: 11\r\n\r\nHello World!");
            assert_eq!(SOCKET_RX_HEADS[idx], 0);
            assert_eq!(SOCKET_RX_LENS[idx], 0);
            assert_eq!(kern_read_u32(MEM_SOCKET_RX_LEN + idx * 4), 0);
        }
    }

    #[test]
    fn test_drain_socket_rx_buf_zero_memmove_head_advance_and_reset() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            let idx = 0usize;
            let payload = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
            SOCKET_RX_BUFS[idx][..payload.len()].copy_from_slice(payload);
            SOCKET_RX_HEADS[idx] = 0;
            SOCKET_RX_LENS[idx] = payload.len();
            kern_write_u32(MEM_SOCKET_RX_LEN + idx * 4, payload.len() as u32);

            // First partial read: 10 bytes ("0123456789")
            let mut chunk1 = [0u8; 10];
            let n1 = drain_socket_rx_buf(idx, chunk1.as_mut_ptr(), chunk1.len());
            assert_eq!(n1, 10);
            assert_eq!(&chunk1, b"0123456789");
            assert_eq!(SOCKET_RX_HEADS[idx], 10);
            assert_eq!(SOCKET_RX_LENS[idx], payload.len());
            // Verify prefix [0..10] in SOCKET_RX_BUFS[0] was NOT overwritten by a memmove
            assert_eq!(&SOCKET_RX_BUFS[idx][..10], b"0123456789");
            assert_eq!(
                kern_read_u32(MEM_SOCKET_RX_LEN + idx * 4),
                (payload.len() - 10) as u32
            );

            // Second partial read: 26 bytes ("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
            let mut chunk2 = [0u8; 26];
            let n2 = drain_socket_rx_buf(idx, chunk2.as_mut_ptr(), chunk2.len());
            assert_eq!(n2, 26);
            assert_eq!(&chunk2, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
            assert_eq!(SOCKET_RX_HEADS[idx], 36);
            assert_eq!(SOCKET_RX_LENS[idx], payload.len());
            // Verify entire prefix [0..36] remains unshifted in place
            assert_eq!(&SOCKET_RX_BUFS[idx][..36], &payload[..36]);
            assert_eq!(
                kern_read_u32(MEM_SOCKET_RX_LEN + idx * 4),
                (payload.len() - 36) as u32
            );

            // Final drain: remaining 26 bytes ("abcdefghijklmnopqrstuvwxyz")
            let mut chunk3 = [0u8; 64];
            let n3 = drain_socket_rx_buf(idx, chunk3.as_mut_ptr(), chunk3.len());
            assert_eq!(n3, 26);
            assert_eq!(&chunk3[..n3], b"abcdefghijklmnopqrstuvwxyz");
            assert_eq!(SOCKET_RX_HEADS[idx], 0);
            assert_eq!(SOCKET_RX_LENS[idx], 0);
            assert_eq!(kern_read_u32(MEM_SOCKET_RX_LEN + idx * 4), 0);

            // Draining an empty buffer returns 0 and keeps head/tail at 0
            let n4 = drain_socket_rx_buf(idx, chunk3.as_mut_ptr(), chunk3.len());
            assert_eq!(n4, 0);
            assert_eq!(SOCKET_RX_HEADS[idx], 0);
            assert_eq!(SOCKET_RX_LENS[idx], 0);
        }
    }

    #[test]
    fn test_inline_html_subresources_preserves_jsonp_and_json_wrappers_with_html_strings() {
        let jsonp_url = b"http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fspidermonkey_jit_suite.html&cb=__hros_j_2";
        let jsonp_js = br#"window["__hros_j_2"] && window["__hros_j_2"]({"status": 200, "body": "<!DOCTYPE html>\n<html><head><title>JIT</title></head><body><h1>OK</h1></body></html>"});"#;
        let mut out = [0u8; 1024];
        let written =
            unsafe { inline_html_subresources(jsonp_url, jsonp_js, out.as_mut_ptr(), out.len()) };
        assert_eq!(&out[..written], jsonp_js);

        // Even on a generic URL, a JSON/JS response whose first non-whitespace byte is not '<'
        // must never have raw `<base href="...">` injected into embedded string literals.
        let json_payload = br#"  {"html": "<!DOCTYPE html><html><head><title>X</title></head><body></body></html>"}"#;
        let written_json = unsafe {
            inline_html_subresources(
                b"http://10.0.2.2:18080/data.json",
                json_payload,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(&out[..written_json], json_payload);

        // Genuine top-level HTML documents still receive `<base href="...">` injection after `<head>`.
        let raw_html =
            b"<!DOCTYPE html><html><head><title>Page</title></head><body>Hi</body></html>";
        let written_html = unsafe {
            inline_html_subresources(
                b"http://10.0.2.2:18080/dir/index.html",
                raw_html,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        let rendered = core::str::from_utf8(&out[..written_html]).expect("valid UTF-8 HTML");
        assert!(rendered.contains(
            "<head>\n<base href=\"http://10.0.2.2:18080/dir/index.html\">\n<title>Page</title>"
        ));
    }
}
