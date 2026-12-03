package com.passhouse.ui;

import com.passhouse.storage.GroupIconStore;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.shape.SVGPath;
import javafx.scene.shape.Shape;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

final class SvgIconsTest {

    @TempDir
    Path tempDir;

    private static List<SVGPath> collectSvgPaths(Node node) {
        List<SVGPath> result = new ArrayList<>();
        if (node instanceof SVGPath svgPath) {
            result.add(svgPath);
        } else if (node instanceof Parent parent) {
            for (Node child : parent.getChildrenUnmodifiable()) {
                result.addAll(collectSvgPaths(child));
            }
        }
        return result;
    }

    private static List<Shape> collectShapes(Node node) {
        List<Shape> result = new ArrayList<>();
        if (node instanceof Shape shape && shape.getStyleClass().contains("group-icon")) {
            result.add(shape);
        } else if (node instanceof Parent parent) {
            for (Node child : parent.getChildrenUnmodifiable()) {
                result.addAll(collectShapes(child));
            }
        }
        return result;
    }

    @ParameterizedTest
    @ValueSource(strings = {"user", "key", "pencil-square", "trash"})
    void loadsActionSvgIconsWithValidGeometry(String iconName) {
        Node icon = SvgIcons.create(iconName, 14);
        List<SVGPath> paths = collectSvgPaths(icon);
        assertFalse(paths.isEmpty(), "Icon must contain at least one SVGPath: " + iconName);

        for (SVGPath path : paths) {
            Bounds bounds = path.getBoundsInLocal();
            assertTrue(bounds.getWidth() > 8.0, "Parsed SVGPath width too small for " + iconName + ": " + bounds);
            assertTrue(bounds.getHeight() > 8.0, "Parsed SVGPath height too small for " + iconName + ": " + bounds);
            assertTrue(path.getStyleClass().contains("action-icon"));
        }

        Parent container = (Parent) icon;
        Bounds scaled = container.getChildrenUnmodifiable().getFirst().getLayoutBounds();
        assertEquals(14.0, scaled.getWidth(), 0.01, "Scaled icon width mismatch for " + iconName);
        assertEquals(14.0, scaled.getHeight(), 0.01, "Scaled icon height mismatch for " + iconName);
    }

    @Test
    void loadsAllTwentyBuiltinGroupIcons() {
        assertEquals(20, GroupIconStore.BUILTIN_ICONS.size());
        for (String name : GroupIconStore.BUILTIN_ICONS) {
            Node icon = SvgIcons.createGroupIcon(name, 16, null);
            List<SVGPath> paths = collectSvgPaths(icon);
            assertFalse(paths.isEmpty(), "Group icon must contain paths: " + name);
            assertTrue(paths.getFirst().getStyleClass().contains("group-icon"));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "chevron-right", "chevron-down", "database", "lock-closed",
            "sun", "moon", "cog", "search", "plus", "upload", "shield",
            "eye", "eye-slash", "bolt", "panel-left", "x-mark"
    })
    void loadsAllUiSvgIcons(String name) {
        Node icon = SvgIcons.createUi(name, 14);
        List<SVGPath> paths = collectSvgPaths(icon);
        assertFalse(paths.isEmpty(), "UI icon must contain paths: " + name);
        assertTrue(paths.getFirst().getStyleClass().contains("ui-icon"));
    }

    @Test
    void rendersCustomLocalSvgAndFallsBackWhenMissing() throws Exception {
        GroupIconStore store = new GroupIconStore(tempDir);
        byte[] customSvg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"9\"/></svg>"
                .getBytes(StandardCharsets.UTF_8);
        String ref = store.saveIconBytes(customSvg);

        Node customNode = SvgIcons.createGroupIcon(ref, 16, store);
        assertFalse(collectShapes(customNode).isEmpty());

        Node fallbackNode = SvgIcons.createGroupIcon("file:0000000000000000000000000000000000000000000000000000000000000000.svg", 16, store);
        assertFalse(collectSvgPaths(fallbackNode).isEmpty());
    }

    @Test
    void throwsOnMissingIcon() {
        assertThrows(IllegalArgumentException.class, () -> SvgIcons.create("does-not-exist", 14));
    }
}
