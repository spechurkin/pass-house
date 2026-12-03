package com.passhouse.storage;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

final class GroupIconStoreTest {

    private static final byte[] MINIMAL_PNG = new byte[]{(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R'};

    private static final byte[] MINIMAL_SVG = ("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\">" + "<path d=\"M2 2h12v12H2z\"/>" + "</svg>").getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path tempDir;

    @Test
    void providesTwentyStandardBuiltinIcons() {
        assertEquals(20, GroupIconStore.BUILTIN_ICONS.size());
    }

    @Test
    void savesAndResolvesValidRasterAndSvgIcons() throws Exception {
        GroupIconStore store = new GroupIconStore(tempDir);

        String pngRef = store.saveIconBytes(MINIMAL_PNG);
        assertTrue(GroupIconStore.isCustomIcon(pngRef));
        assertTrue(pngRef.endsWith(".png"));

        Optional<Path> pngPath = store.resolveLocalIcon(pngRef);
        assertTrue(pngPath.isPresent());
        assertTrue(Files.isRegularFile(pngPath.get()));

        String svgRef = store.saveIconBytes(MINIMAL_SVG);
        assertTrue(svgRef.endsWith(".svg"));
        assertTrue(store.resolveLocalIcon(svgRef).isPresent());
        assertEquals(2, store.listCustomIcons().size());
    }

    @Test
    void rejectsPathTraversalAndUnsupportedPayloads() {
        GroupIconStore store = new GroupIconStore(tempDir);

        assertTrue(store.resolveLocalIcon("file:../evil.png").isEmpty());
        assertTrue(store.resolveLocalIcon("file:not-a-hash.png").isEmpty());
        assertTrue(store.resolveLocalIcon("globe").isEmpty());

        GroupIconStore.IconDownloadException htmlErr = assertThrows(GroupIconStore.IconDownloadException.class, () -> store.saveIconBytes("<html><body>not an icon</body></html>".getBytes(StandardCharsets.UTF_8)));
        assertEquals(GroupIconStore.ErrorKind.UNSUPPORTED_FORMAT, htmlErr.kind());

        GroupIconStore.IconDownloadException xxeErr = assertThrows(GroupIconStore.IconDownloadException.class, () -> store.saveIconBytes("<!DOCTYPE svg><svg><path d=\"M0 0h10v10z\"/></svg>".getBytes(StandardCharsets.UTF_8)));
        assertEquals(GroupIconStore.ErrorKind.UNSUPPORTED_FORMAT, xxeErr.kind());

        GroupIconStore.IconDownloadException sizeErr = assertThrows(GroupIconStore.IconDownloadException.class, () -> store.saveIconBytes(new byte[GroupIconStore.MAX_ICON_BYTES + 1]));
        assertEquals(GroupIconStore.ErrorKind.TOO_LARGE, sizeErr.kind());
    }

    @Test
    void blocksNonHttpSchemesAndPrivateHosts() {
        GroupIconStore store = new GroupIconStore(tempDir);

        assertEquals(GroupIconStore.ErrorKind.INVALID_URL, assertThrows(GroupIconStore.IconDownloadException.class, () -> store.downloadFromUrl("file:///etc/passwd")).kind());
        assertEquals(GroupIconStore.ErrorKind.BLOCKED_HOST, assertThrows(GroupIconStore.IconDownloadException.class, () -> store.downloadFromUrl("http://127.0.0.1/a.png")).kind());
        assertEquals(GroupIconStore.ErrorKind.BLOCKED_HOST, assertThrows(GroupIconStore.IconDownloadException.class, () -> store.downloadFromUrl("http://localhost/a.png")).kind());
        assertEquals(GroupIconStore.ErrorKind.BLOCKED_HOST, assertThrows(GroupIconStore.IconDownloadException.class, () -> store.downloadFromUrl("http://192.168.1.5/a.png")).kind());
    }

    @Test
    void downloadsAndCachesIconFromHttpServer() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/icon.svg", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "image/svg+xml");
            exchange.sendResponseHeaders(200, MINIMAL_SVG.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(MINIMAL_SVG);
            }
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            GroupIconStore store = new GroupIconStore(tempDir, HttpClient.newHttpClient(), false);
            String ref = store.downloadFromUrl("http://127.0.0.1:" + port + "/icon.svg");
            assertTrue(ref.startsWith(GroupIconStore.CUSTOM_PREFIX));
            assertTrue(ref.endsWith(".svg"));
            assertTrue(store.resolveLocalIcon(ref).isPresent());
        } finally {
            server.stop(0);
        }
    }
}
