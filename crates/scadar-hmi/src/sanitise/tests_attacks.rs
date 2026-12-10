//! XSS and parser-differential vectors against the tokenizer and allow-list.

use super::*;

fn refused(svg: &str) -> bool {
    matches!(sanitise_svg(svg), Err(HmiError::UnsafeSvg { .. }))
}

fn malformed(svg: &str) -> bool {
    matches!(sanitise_svg(svg), Err(HmiError::MalformedSvg(_)))
}

fn wrap(body: &str) -> String {
    format!(r#"<svg xmlns="http://www.w3.org/2000/svg">{body}</svg>"#)
}

/// Sanitise, and check the output is stable under a second pass (well-formed, escaped).
fn clean(svg: &str) -> HmiResult<String> {
    let out = sanitise_svg(svg)?;
    assert_eq!(sanitise_svg(&out)?, out, "not stable: {out}");
    Ok(out)
}

#[test]
fn cdata_is_escaped_text() -> HmiResult<()> {
    let out = clean(&wrap(
        "<text><![CDATA[</text><script>alert(1)</script>]]></text>",
    ))?;
    assert!(!out.contains("<script"), "{out}");
    assert!(out.contains("&lt;/text&gt;&lt;script&gt;alert(1)"), "{out}");
    let out = clean(&wrap(
        "<style><![CDATA[@import url(http://evil.example/x.css);]]></style><rect/>",
    ))?;
    assert!(!out.contains("import"), "{out}");
    assert!(malformed(&wrap("<text><![CDATA[open</text>")));
    Ok(())
}

#[test]
fn comments_and_processing_instructions_are_dropped() -> HmiResult<()> {
    let out = clean(&wrap(
        r#"<!-- a > b -- <script>x</script> --><?xml-stylesheet href="http://evil.example/x.css"?><rect/>"#,
    ))?;
    assert_eq!(
        out,
        r#"<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>"#
    );
    let out = clean(concat!(
        r#"<?xml version="1.0" encoding="UTF-7"?>"#,
        r#"<svg><text>+ADw-script+AD4-</text></svg>"#
    ))?;
    assert!(!out.contains("<?") && !out.contains("UTF-7"), "{out}");
    Ok(())
}

#[test]
fn quotes_are_re_escaped() -> HmiResult<()> {
    let out = clean(&wrap(r#"<rect class='a"b>' id="c'd&#60;"/>"#))?;
    assert!(
        out.contains(r#"class="a&quot;b&gt;" id="c&apos;d&lt;""#),
        "{out}"
    );
    assert!(malformed(&wrap("<rect class=a/>")));
    assert!(malformed(&wrap(r#"<rect class="a' />"#)));
    Ok(())
}

#[test]
fn duplicate_and_aliased_links_are_all_checked() -> HmiResult<()> {
    assert!(malformed(&wrap(r##"<use href="#a" href="#b"/>"##)));
    assert!(refused(&wrap(
        r##"<use href="#a" xlink:href="javascript:alert(1)"/>"##
    )));
    assert!(refused(&wrap(
        r##"<use xlink:href="http://evil.example/x.svg#a" href="#a"/>"##
    )));
    let out = clean(&wrap(r##"<use xlink:href="#a" href="#b"/>"##))?;
    assert!(out.contains(r##"<use href="#a"/>"##), "{out}");
    Ok(())
}

#[test]
fn namespace_prefixes_and_redefinitions() -> HmiResult<()> {
    assert!(refused(&wrap("<svg:script>alert(1)</svg:script>")));
    assert!(refused(&wrap("<x:foreignObject/>")));
    assert!(refused(&wrap(
        r#"<use xmlns:foo="http://www.w3.org/1999/xlink" foo:href="http://evil.example/"/>"#
    )));
    let out = clean(&wrap(
        r##"<use xmlns:foo="http://www.w3.org/1999/xlink" foo:href="#a"/>"##,
    ))?;
    assert!(out.contains(r##"<use href="#a"/>"##), "{out}");
    // A redefined default namespace is dropped; only the SVG one is written.
    let out = clean(
        r#"<svg xmlns="http://www.w3.org/1999/xhtml"><g xmlns="http://www.w3.org/1999/xhtml"><rect/></g></svg>"#,
    )?;
    assert!(!out.contains("xhtml"), "{out}");
    assert!(out.starts_with(r#"<svg xmlns="http://www.w3.org/2000/svg">"#));
    // A prefixed element is not an allowed element, whatever its prefix maps to.
    let out = clean(&wrap(
        r#"<svg:rect xmlns:svg="http://www.w3.org/2000/svg"/>"#,
    ))?;
    assert!(!out.contains("rect"), "{out}");
    assert!(malformed(
        r#"<svg:svg xmlns:svg="http://www.w3.org/2000/svg"/>"#
    ));
    Ok(())
}

#[test]
fn case_variations() -> HmiResult<()> {
    assert!(refused(&wrap("<ScRiPt>1</ScRiPt>")));
    assert!(refused(&wrap(r#"<rect onLoad="x()"/>"#)));
    assert!(refused(&wrap(r#"<image href="JAVASCRIPT:x"/>"#)));
    assert!(malformed("<SVG></SVG>"));
    // Case-variant names are other elements and attributes in XML: dropped. Any
    // `href` spelling is still checked as a link and written as a lowercase `href`.
    let out = clean(&wrap(r##"<RECT/><rect STYLE="fill:red" HREF="#a"/>"##))?;
    assert!(
        out.contains(r##"<rect href="#a"/>"##) && !out.contains("RECT"),
        "{out}"
    );
    assert!(refused(&wrap(r#"<use HREF="http://evil.example/"/>"#)));
    Ok(())
}

#[test]
fn references_in_names_are_malformed_and_in_values_are_escaped() -> HmiResult<()> {
    assert!(malformed(&wrap("<s&#99;ript/>")));
    assert!(malformed(&wrap(r#"<rect &#111;nclick="x"/>"#)));
    assert!(malformed(&wrap(r#"<rect on&#99;lick="x"/>"#)));
    let out = clean(&wrap(
        r#"<text class="&#34;&#62;&#60;script&#x3e;">&#60;script&#x3E;alert(1)&lt;/script></text>"#,
    ))?;
    assert!(!out.contains("<script"), "{out}");
    assert!(out.contains(r#"class="&quot;&gt;&lt;script&gt;""#), "{out}");
    Ok(())
}

#[test]
fn nul_and_control_characters_are_malformed() {
    for bad in [
        wrap("<text>a\0b</text>"),
        wrap("<text>&#0;</text>"),
        wrap("<text>&#1;</text>"),
        wrap(r#"<rect class="&#x1F;"/>"#),
        wrap("<text>\u{8}</text>"),
        wrap("<text>&#xFFFE;</text>"),
        wrap("<text>&#xD800;</text>"),
    ] {
        assert!(malformed(&bad), "{bad:?}");
    }
}

#[test]
fn animation_elements_are_dropped_or_refused() -> HmiResult<()> {
    let out = clean(&wrap(
        r##"<rect id="r"><set attributeName="fill" to="red"/><animate attributeName="href" values="#a"/></rect><animateTransform/><discard/>"##,
    ))?;
    assert!(!out.contains("set") && !out.contains("animate") && !out.contains("discard"));
    assert!(refused(&wrap(
        r#"<a><set attributeName="href" to="javascript:alert(1)"/></a>"#
    )));
    assert!(refused(&wrap(
        r#"<animate attributeName="onclick" onbegin="alert(1)"/>"#
    )));
    Ok(())
}

#[test]
fn links_and_dropped_targets() -> HmiResult<()> {
    let out = clean(&wrap(r##"<a id="x"><rect/></a><use href="#x"/>"##))?;
    assert!(!out.contains("<a"), "{out}");
    assert!(out.contains(r##"<use href="#x"/>"##), "{out}");
    assert!(refused(&wrap(r#"<a href="https://evil.example/">x</a>"#)));
    assert!(refused(&wrap(r##"<use href="#a b"/>"##)));
    assert!(refused(&wrap(r##"<use href="#a&#34;onload=x"/>"##)));
    Ok(())
}

#[test]
fn style_escapes_and_fetching_functions() -> HmiResult<()> {
    let out = clean(&wrap(
        r#"<rect style="fill:u\72l(http://evil.example/); stroke: \75 rl(http://evil.example/)"/>"#,
    ))?;
    assert!(out.contains("<rect/>"), "{out}");
    let out = clean(&wrap(r#"<rect fill="u\72l(http://evil.example/)"/>"#))?;
    assert!(out.contains("<rect/>"), "{out}");
    assert!(refused(&wrap(
        r#"<rect style="fill: URL ( 'http://evil.example/' )"/>"#
    )));
    assert!(refused(&wrap(
        r#"<rect mask="image-set('http://evil.example/m.png' 1x)"/>"#
    )));
    assert!(refused(&wrap(
        r#"<rect style="mask: -webkit-image-set('//evil.example/m.png' 1x)"/>"#
    )));
    assert!(refused(&wrap(
        r#"<rect mask="src('http://evil.example/m')"/>"#
    )));
    assert!(refused(&wrap(r##"<rect fill="-moz-element(#app)"/>"##)));
    // Not presentation: the same words are ordinary text.
    clean(&wrap(r#"<rect aria-label="image(1)"/>"#))?;
    Ok(())
}

#[test]
fn image_data_uris_are_raster_only() {
    for bad in [
        r#"<image href="data:image/svg+xml;base64,PHN2Zz4="/>"#,
        r#"<image href="data:image/svg+xml,&lt;svg onload='x()'/&gt;"/>"#,
        r#"<image href="data:image/png;base64,iVBO R"/>"#,
        r#"<image href="data:image/png,raw"/>"#,
        r#"<image href="DATA:image/png;base64,iVBO"/>"#,
        r#"<image href="data:text/html;base64,PGI+"/>"#,
    ] {
        assert!(refused(&wrap(bad)), "{bad}");
    }
}

#[test]
fn byte_order_mark_and_text_outside_the_root() -> HmiResult<()> {
    let out = clean("\u{feff}<svg/>")?;
    assert_eq!(out, r#"<svg xmlns="http://www.w3.org/2000/svg"/>"#);
    assert!(malformed("<svg/>junk"));
    assert!(malformed("<svg/><![CDATA[x]]>"));
    assert!(malformed("<svg><g></svg>"));
    assert!(malformed("<svg><rect></svg>"));
    assert!(malformed("<svg><rect"));
    assert!(malformed("<svg/>\u{feff}"));
    Ok(())
}

#[test]
fn attribute_count_is_bounded() {
    let attrs: String = (0..300).map(|i| format!(" a{i}=\"1\"")).collect();
    assert!(refused(&wrap(&format!("<rect{attrs}/>"))));
    let attrs: String = (0..200).map(|i| format!(" a{i}=\"1\"")).collect();
    assert!(sanitise_svg(&wrap(&format!("<rect{attrs}/>"))).is_ok());
}
