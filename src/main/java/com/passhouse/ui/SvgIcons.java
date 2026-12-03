package com.passhouse.ui;

import com.passhouse.model.PasswordGroup;
import com.passhouse.storage.GroupIconStore;
import javafx.scene.Group;
import javafx.scene.Node;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import javafx.scene.shape.*;
import javafx.scene.transform.Scale;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Loads bundled vector SVG icons (password actions, UI controls, 20 standard group icons)
 * and locally cached custom group icons (SVG or raster) into JavaFX nodes.
 */
final class SvgIcons {

    private static final List<String> SEARCH_PREFIXES = List.of(
            "/icons/password/",
            "/icons/ui/",
            "/icons/groups/",
            "/icons/"
    );
    private static final Map<String, IconSpec> RESOURCE_CACHE = new ConcurrentHashMap<>();
    private static final Map<Path, IconSpec> FILE_SVG_CACHE = new ConcurrentHashMap<>();
    private static final Map<Path, Image> FILE_IMAGE_CACHE = new ConcurrentHashMap<>();

    private SvgIcons() {
    }

    static Node create(String name, double size) {
        IconSpec spec = RESOURCE_CACHE.computeIfAbsent("any:" + name, k -> loadFromSearchPaths(name));
        return renderSpec(spec, size, "action-icon");
    }

    static Node createUi(String name, double size) {
        IconSpec spec = RESOURCE_CACHE.computeIfAbsent("ui:" + name, k -> loadResource("/icons/ui/" + name + ".svg"));
        return renderSpec(spec, size, "ui-icon");
    }

    static Node createGroupIcon(String iconRef, double size, GroupIconStore iconStore) {
        if (GroupIconStore.isCustomIcon(iconRef) && iconStore != null) {
            Optional<Path> local = iconStore.resolveLocalIcon(iconRef);
            if (local.isPresent()) {
                Node custom = renderCustomLocalIcon(local.get(), size);
                if (custom != null) {
                    return custom;
                }
            }
        }
        String resolved = (GroupIconStore.isBuiltinIcon(iconRef))
                ? iconRef
                : PasswordGroup.DEFAULT_ICON;
        IconSpec spec = RESOURCE_CACHE.computeIfAbsent(
                "group:" + resolved,
                k -> loadResource("/icons/groups/" + resolved + ".svg")
        );
        return renderSpec(spec, size, "group-icon");
    }

    private static Node renderCustomLocalIcon(Path path, double size) {
        String lower = path.getFileName().toString().toLowerCase(Locale.ROOT);
        if (lower.endsWith(".svg")) {
            try {
                IconSpec spec = FILE_SVG_CACHE.computeIfAbsent(path, SvgIcons::loadFromFileUnchecked);
                return renderSpec(spec, size, "group-icon");
            } catch (RuntimeException ignored) {
                return null;
            }
        }
        try {
            Image image = FILE_IMAGE_CACHE.computeIfAbsent(path, p -> new Image(p.toUri().toString(), 64, 64, true, true, false));
            if (image.isError()) {
                FILE_IMAGE_CACHE.remove(path);
                return null;
            }
            return getContainer(size, image);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static StackPane getContainer(double size, Image image) {
        ImageView view = new ImageView(image);
        view.setFitWidth(size);
        view.setFitHeight(size);
        view.setPreserveRatio(true);
        view.setSmooth(true);

        Rectangle clip = new Rectangle(size, size);
        clip.setArcWidth(4);
        clip.setArcHeight(4);
        view.setClip(clip);

        StackPane container = new StackPane(view);
        container.setMinSize(size, size);
        container.setPrefSize(size, size);
        container.setMaxSize(size, size);
        container.setMouseTransparent(true);
        return container;
    }

    private static Node renderSpec(IconSpec spec, double size, String styleClass) {
        double scale = size / Math.max(spec.width(), spec.height());

        // Transparent viewBox frame keeps optical alignment across icons with different ink bounds.
        Rectangle frame = new Rectangle(spec.minX(), spec.minY(), spec.width(), spec.height());
        frame.setFill(Color.TRANSPARENT);

        Group content = new Group(frame);
        for (ShapeSpec shapeSpec : spec.shapes()) {
            Shape shape = instantiateShape(shapeSpec);
            shape.getStyleClass().add(styleClass);
            if (!"action-icon".equals(styleClass)) {
                shape.getStyleClass().add("svg-glyph");
            }
            content.getChildren().add(shape);
        }
        content.getTransforms().add(new Scale(scale, scale, spec.minX(), spec.minY()));

        StackPane container = new StackPane(new Group(content));
        container.setMinSize(size, size);
        container.setPrefSize(size, size);
        container.setMaxSize(size, size);
        container.setMouseTransparent(true);
        return container;
    }

    private static Shape instantiateShape(ShapeSpec spec) {
        return switch (spec) {
            case PathSpec p -> {
                SVGPath path = new SVGPath();
                path.setContent(p.content());
                path.setFillRule(p.fillRule());
                yield path;
            }
            case CircleSpec c -> new Circle(c.cx(), c.cy(), c.r());
            case RectSpec r -> {
                Rectangle rect = new Rectangle(r.x(), r.y(), r.w(), r.h());
                rect.setArcWidth(r.rx() * 2);
                rect.setArcHeight(r.ry() * 2);
                yield rect;
            }
            case EllipseSpec e -> new Ellipse(e.cx(), e.cy(), e.rx(), e.ry());
            case PolySpec p -> p.closed() ? new Polygon(p.points()) : new Polyline(p.points());
            case LineSpec l -> {
                Line line = new Line(l.x1(), l.y1(), l.x2(), l.y2());
                line.setStrokeWidth(1.5);
                yield line;
            }
        };
    }

    private static IconSpec loadFromSearchPaths(String name) {
        for (String prefix : SEARCH_PREFIXES) {
            String candidate = prefix + name + ".svg";
            if (SvgIcons.class.getResource(candidate) != null) {
                return loadResource(candidate);
            }
        }
        throw new IllegalArgumentException("SVG icon resource not found: " + name);
    }

    private static IconSpec loadResource(String resourcePath) {
        try (InputStream in = SvgIcons.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                throw new IllegalArgumentException("SVG icon resource not found: " + resourcePath);
            }
            return parseSvgStream(in, resourcePath);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load SVG icon: " + resourcePath, e);
        }
    }

    private static IconSpec loadFromFileUnchecked(Path path) {
        try (InputStream in = Files.newInputStream(path)) {
            return parseSvgStream(in, path.toString());
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load SVG file: " + path, e);
        }
    }

    private static IconSpec parseSvgStream(InputStream in, String label) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setExpandEntityReferences(false);
            Document doc = factory.newDocumentBuilder().parse(in);
            Element root = doc.getDocumentElement();

            double[] viewBox = parseViewBox(root, label);
            List<ShapeSpec> shapes = new ArrayList<>();
            collectShapes(root, shapes);
            if (shapes.isEmpty()) {
                throw new IllegalStateException("SVG icon has no renderable vector shapes: " + label);
            }
            return new IconSpec(viewBox[0], viewBox[1], viewBox[2], viewBox[3], List.copyOf(shapes));
        } catch (IOException | ParserConfigurationException | SAXException e) {
            throw new IllegalStateException("Failed to parse SVG icon: " + label, e);
        }
    }

    private static void collectShapes(Element root, List<ShapeSpec> shapes) {
        NodeList nodes = root.getElementsByTagName("*");
        for (int i = 0; i < nodes.getLength(); i++) {
            Element el = (Element) nodes.item(i);
            String tag = el.getTagName().toLowerCase(Locale.ROOT);
            int colon = tag.indexOf(':');
            if (colon >= 0) {
                tag = tag.substring(colon + 1);
            }
            switch (tag) {
                case "path" -> {
                    String d = el.getAttribute("d");
                    if (!d.isBlank()) {
                        FillRule rule = "evenodd".equalsIgnoreCase(el.getAttribute("fill-rule"))
                                ? FillRule.EVEN_ODD
                                : FillRule.NON_ZERO;
                        shapes.add(new PathSpec(d.trim(), rule));
                    }
                }
                case "circle" -> {
                    double r = parseDouble(el.getAttribute("r"), 0);
                    if (r > 0) {
                        shapes.add(new CircleSpec(parseDouble(el.getAttribute("cx"), 0), parseDouble(el.getAttribute("cy"), 0), r));
                    }
                }
                case "rect" -> {
                    double w = parseDouble(el.getAttribute("width"), 0);
                    double h = parseDouble(el.getAttribute("height"), 0);
                    if (w > 0 && h > 0) {
                        double rx = parseDouble(el.getAttribute("rx"), 0);
                        double ry = parseDouble(el.getAttribute("ry"), rx);
                        shapes.add(new RectSpec(parseDouble(el.getAttribute("x"), 0), parseDouble(el.getAttribute("y"), 0), w, h, rx, ry));
                    }
                }
                case "ellipse" -> {
                    double rx = parseDouble(el.getAttribute("rx"), 0);
                    double ry = parseDouble(el.getAttribute("ry"), 0);
                    if (rx > 0 && ry > 0) {
                        shapes.add(new EllipseSpec(parseDouble(el.getAttribute("cx"), 0), parseDouble(el.getAttribute("cy"), 0), rx, ry));
                    }
                }
                case "polygon", "polyline" -> {
                    double[] pts = parsePoints(el.getAttribute("points"));
                    if (pts.length >= 4) {
                        shapes.add(new PolySpec(pts, "polygon".equals(tag)));
                    }
                }
                case "line" -> shapes.add(new LineSpec(
                        parseDouble(el.getAttribute("x1"), 0),
                        parseDouble(el.getAttribute("y1"), 0),
                        parseDouble(el.getAttribute("x2"), 0),
                        parseDouble(el.getAttribute("y2"), 0)
                ));
                default -> {
                    // Non-shape container/metadata element.
                }
            }
        }
    }

    private static double[] parseViewBox(Element root, String label) {
        String raw = root.getAttribute("viewBox");
        if (!raw.isBlank()) {
            String[] parts = raw.trim().split("[\\s,]+");
            if (parts.length == 4) {
                double minX = Double.parseDouble(parts[0]);
                double minY = Double.parseDouble(parts[1]);
                double width = Double.parseDouble(parts[2]);
                double height = Double.parseDouble(parts[3]);
                if (width > 0 && height > 0) {
                    return new double[]{minX, minY, width, height};
                }
            }
            throw new IllegalStateException("Invalid viewBox in " + label + ": " + raw);
        }
        double w = parseDouble(root.getAttribute("width"), 16);
        double h = parseDouble(root.getAttribute("height"), 16);
        return new double[]{0, 0, w > 0 ? w : 16, h > 0 ? h : 16};
    }

    private static double parseDouble(String raw, double fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        String cleaned = raw.trim().replaceAll("(px|pt|em|rem|%)$", "");
        try {
            return Double.parseDouble(cleaned);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static double[] parsePoints(String raw) {
        if (raw == null || raw.isBlank()) {
            return new double[0];
        }
        String[] tokens = raw.trim().split("[\\s,]+");
        double[] values = new double[tokens.length];
        int count = 0;
        for (String tok : tokens) {
            try {
                values[count++] = Double.parseDouble(tok);
            } catch (NumberFormatException ignored) {
                // Skip malformed token.
            }
        }
        if (count == values.length) {
            return values;
        }
        double[] trimmed = new double[count];
        System.arraycopy(values, 0, trimmed, 0, count);
        return trimmed;
    }

    private sealed interface ShapeSpec permits PathSpec, CircleSpec, RectSpec, EllipseSpec, PolySpec, LineSpec {
    }

    private record PathSpec(String content, FillRule fillRule) implements ShapeSpec {
    }

    private record CircleSpec(double cx, double cy, double r) implements ShapeSpec {
    }

    private record RectSpec(double x, double y, double w, double h, double rx, double ry) implements ShapeSpec {
    }

    private record EllipseSpec(double cx, double cy, double rx, double ry) implements ShapeSpec {
    }

    private record PolySpec(double[] points, boolean closed) implements ShapeSpec {
    }

    private record LineSpec(double x1, double y1, double x2, double y2) implements ShapeSpec {
    }

    private record IconSpec(double minX, double minY, double width, double height, List<ShapeSpec> shapes) {
    }
}
