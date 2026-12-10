use super::*;

fn refused(svg: &str) -> bool {
    matches!(sanitise_svg(svg), Err(HmiError::UnsafeSvg { .. }))
}

fn wrap(body: &str) -> String {
    format!(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">{body}</svg>"#)
}

#[test]
fn keeps_allowed_graphics_and_bindings() -> HmiResult<()> {
    let svg = wrap(
        r##"<defs><linearGradient id="g"><stop offset="0" stop-color="#ccc"/></linearGradient></defs>
<g transform="translate(1 1)" class="pump"><rect x="1" y="2" width="3" height="4" fill="url(#g)"
 data-tag="PUMP_01.RUN" data-bind="fill" data-faceplate="pump"/><text x="1" y="9">a &lt; b</text>
<use href="#g"/></g>"##,
    );
    let out = sanitise_svg(&svg)?;
    assert!(out.starts_with(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">"#));
    assert!(out.contains(r#"data-tag="PUMP_01.RUN" data-bind="fill" data-faceplate="pump""#));
    assert!(out.contains(r#"fill="url(#g)""#));
    assert!(out.contains("a &lt; b"));
    assert!(out.contains(r##"<use href="#g"/>"##));
    assert!(out.ends_with("</svg>"));
    // Sanitising its own output changes nothing.
    assert_eq!(sanitise_svg(&out)?, out);
    Ok(())
}

#[test]
fn refuses_script_and_foreign_object() {
    assert!(refused(&wrap("<script>alert(1)</script>")));
    assert!(refused(&wrap("<SCRIPT>alert(1)</SCRIPT>")));
    assert!(refused(&wrap(
        r#"<foreignObject><div xmlns="http://www.w3.org/1999/xhtml">x</div></foreignObject>"#
    )));
    // Even buried in a dropped subtree.
    assert!(refused(&wrap("<metadata><script>1</script></metadata>")));
}

#[test]
fn refuses_event_handlers() {
    assert!(refused(r#"<svg onload="alert(1)"></svg>"#));
    assert!(refused(&wrap(r#"<rect ONCLICK="x()"/>"#)));
    assert!(refused(&wrap(r#"<g><a onmouseover="x()"/></g>"#)));
}

#[test]
fn refuses_script_and_external_links() {
    assert!(refused(&wrap(r#"<use href="javascript:alert(1)"/>"#)));
    assert!(refused(&wrap(
        r#"<use xlink:href="&#106;avascript:alert(1)"/>"#
    )));
    assert!(refused(&wrap(
        r#"<use href="https://evil.example/x.svg#a"/>"#
    )));
    assert!(refused(&wrap(r#"<use href="//evil.example/x.svg#a"/>"#)));
    assert!(refused(&wrap(
        r#"<use href="data:image/svg+xml;base64,PHN2Zy8+"/>"#
    )));
    assert!(refused(&wrap(r#"<image href="data:text/html,<b>x</b>"/>"#)));
    assert!(refused(&wrap(
        r#"<rect fill="url(https://evil.example/p)"/>"#
    )));
    assert!(refused(&wrap(r#"<rect fill="URL( 'http://evil')"/>"#)));
    assert!(refused(&wrap(r#"<rect class="java&#9;script:x"/>"#)));
}

#[test]
fn nested_evil_in_use_is_refused() {
    assert!(refused(&wrap(
        r##"<defs><g id="a"><use href="#b" onload="x()"/></g></defs><use href="#a"/>"##
    )));
    assert!(refused(&wrap(
        r#"<symbol id="s"><use xlink:href="http://evil.example/sprite.svg#p"/></symbol>"#
    )));
}

#[test]
fn allows_raster_data_images_only_on_image() -> HmiResult<()> {
    let out = sanitise_svg(&wrap(
        r#"<image href="data:image/png;base64,iVBORw0KGgo=" width="1"/>"#,
    ))?;
    assert!(out.contains(r#"<image href="data:image/png;base64,iVBORw0KGgo=" width="1"/>"#));
    assert!(refused(&wrap(
        r#"<use href="data:image/png;base64,iVBO"/>"#
    )));
    Ok(())
}

#[test]
fn range_attributes_must_be_numbers() -> HmiResult<()> {
    let out = sanitise_svg(&wrap(
        r#"<rect data-min="0" data-max="5.5"/><rect data-min="x" data-max="inf"/>"#,
    ))?;
    assert!(
        out.contains(r#"<rect data-min="0" data-max="5.5"/><rect/>"#),
        "{out}"
    );
    Ok(())
}

#[test]
fn style_attribute_becomes_presentation_attributes() -> HmiResult<()> {
    let out = sanitise_svg(&wrap(
        r##"<rect style="fill:#f00; stroke-width: 2; position: fixed; behavior: x" x="1"/>"##,
    ))?;
    assert!(
        out.contains(r##"<rect x="1" fill="#f00" stroke-width="2"/>"##),
        "{out}"
    );
    assert!(!out.contains("style"));
    assert!(refused(&wrap(
        r#"<rect style="fill: url(http://evil.example/x)"/>"#
    )));
    Ok(())
}

#[test]
fn style_overrides_attribute_and_last_duplicate_wins() -> HmiResult<()> {
    let out = sanitise_svg(&wrap(
        r##"<rect fill="#0f0" style="fill:#f00; stroke:#111; stroke:#222"/>"##,
    ))?;
    assert!(out.contains(r##"fill="#f00""##), "{out}");
    assert!(!out.contains("#0f0"), "{out}");
    assert!(out.contains(r##"stroke="#222""##), "{out}");
    assert!(!out.contains("#111"), "{out}");
    Ok(())
}

#[test]
fn drops_style_elements_unknown_elements_and_attributes() -> HmiResult<()> {
    let out = sanitise_svg(&wrap(
        r#"<style>@import url(http://evil.example/x.css);</style><!-- c --><?pi x?>
<metadata><rdf:RDF>secret</rdf:RDF></metadata><a><rect/></a>
<rect x="1" inkscape:label="L" data-other="1" sodipodi:type="x"/>"#,
    ))?;
    assert!(!out.contains("style"));
    assert!(!out.contains("import"));
    assert!(!out.contains("secret"));
    assert!(!out.contains("<a"));
    assert!(!out.contains("inkscape"));
    assert!(!out.contains("data-other"));
    assert!(out.contains(r#"<rect x="1"/>"#));
    Ok(())
}

#[test]
fn doctype_and_entities_are_refused() {
    let laughs = r#"<?xml version="1.0"?>
<!DOCTYPE svg [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>
<svg><text>&lol2;</text></svg>"#;
    assert!(refused(laughs));
    assert!(refused(&wrap("<text>&lol;</text>")));
    assert!(refused(
        r#"<!DOCTYPE svg SYSTEM "http://evil.example/x.dtd"><svg/>"#
    ));
}

#[test]
fn malformed_documents_are_refused() {
    for bad in [
        "",
        "<g/>",
        "<svg>",
        "<svg></g>",
        "<svg/><svg/>",
        "text<svg/>",
        r#"<svg x=1/>"#,
        r#"<svg x="1"y="2"/>"#,
        r#"<svg x="1" x="2"/>"#,
        "<svg><text>&amp</text></svg>",
        "<svg><!-- open</svg>",
    ] {
        assert!(
            matches!(sanitise_svg(bad), Err(HmiError::MalformedSvg(_))),
            "{bad}"
        );
    }
}

#[test]
fn size_and_depth_are_bounded() {
    let deep = format!(
        "{}{}",
        "<g>".repeat(MAX_SVG_DEPTH + 1),
        "</g>".repeat(MAX_SVG_DEPTH + 1)
    );
    assert!(refused(&wrap(&deep)));
    let big = wrap(&" ".repeat(MAX_SVG_BYTES));
    assert!(refused(&big));
}
