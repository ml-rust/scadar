//! Allow-lists and deny-lists the sanitiser checks every element and attribute against.

/// Elements kept in a sanitised SVG; any other element is dropped with its content.
pub const ALLOWED_SVG_ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "title",
    "desc",
    "defs",
    "use",
    "symbol",
    "linearGradient",
    "radialGradient",
    "stop",
    "clipPath",
    "mask",
    "marker",
    "image",
];

/// Elements whose presence refuses the whole document.
pub(super) const REFUSED_ELEMENTS: &[&str] =
    &["script", "foreignobject", "iframe", "embed", "object"];

/// Non-presentation attributes kept in a sanitised SVG.
pub(super) const STRUCTURE_ATTRS: &[&str] = &[
    "id",
    "class",
    "transform",
    "data-tag",
    "data-bind",
    "data-faceplate",
    "viewBox",
    "preserveAspectRatio",
    "width",
    "height",
    "x",
    "y",
    "x1",
    "y1",
    "x2",
    "y2",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "fx",
    "fy",
    "fr",
    "d",
    "points",
    "dx",
    "dy",
    "rotate",
    "textLength",
    "lengthAdjust",
    "pathLength",
    "gradientUnits",
    "gradientTransform",
    "spreadMethod",
    "offset",
    "clipPathUnits",
    "maskUnits",
    "maskContentUnits",
    "markerWidth",
    "markerHeight",
    "markerUnits",
    "refX",
    "refY",
    "orient",
    "xml:space",
    "role",
    "aria-label",
    "version",
];

/// Presentation attributes kept in a sanitised SVG; also the properties a `style`
/// attribute is converted into.
pub const PRESENTATION_ATTRS: &[&str] = &[
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-opacity",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-dasharray",
    "stroke-dashoffset",
    "stroke-miterlimit",
    "opacity",
    "visibility",
    "display",
    "font-family",
    "font-size",
    "font-weight",
    "font-style",
    "text-anchor",
    "dominant-baseline",
    "alignment-baseline",
    "letter-spacing",
    "stop-color",
    "stop-opacity",
    "clip-path",
    "clip-rule",
    "mask",
    "marker-start",
    "marker-mid",
    "marker-end",
    "vector-effect",
    "shape-rendering",
    "text-rendering",
];

/// Scale bounds of the `bar-height` and `bar-width` bind modes; kept only when they hold
/// a finite number.
pub const RANGE_ATTRS: &[&str] = &["data-min", "data-max"];

/// Raster formats an `<image>` may embed as a base64 `data:` URI.
pub(super) const IMAGE_DATA_PREFIXES: &[&str] = &[
    "data:image/png;base64,",
    "data:image/jpeg;base64,",
    "data:image/gif;base64,",
    "data:image/webp;base64,",
];

/// CSS functions that fetch a resource without `url(...)`, such as
/// `image-set("https://...")` in a `mask`; `-webkit-`/`-moz-` forms contain these.
pub(super) const CSS_FETCH_FUNCTIONS: &[&str] =
    &["image-set(", "image(", "src(", "element(", "cross-fade("];
