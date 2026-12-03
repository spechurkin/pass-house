package com.passhouse.audit;

import com.passhouse.audit.PasswordAuditService.BreachAuditReport;
import com.passhouse.audit.PasswordAuditService.BreachResult;
import com.passhouse.audit.PasswordAuditService.BreachState;
import com.passhouse.audit.PasswordAuditService.DuplicateGroup;
import com.passhouse.model.PasswordEntry;
import com.passhouse.model.PasswordGroup;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

final class PasswordAuditServiceTest {

    @Test
    void findsDuplicatePasswordsAcrossGroupsAndRespectsCaseSensitivity() {
        PasswordEntry e1 = PasswordEntry.create(PasswordGroup.INTERNET_ID, "https://github.com", "alice", "SharedPass!1", List.of(), "");
        PasswordEntry e2 = PasswordEntry.create(PasswordGroup.LOCAL_ID, "http://192.168.1.10", "admin", "SharedPass!1", List.of(), "");
        PasswordEntry e3 = PasswordEntry.create(PasswordGroup.PHONE_ID, "android://app@com.example", "alice", "SharedPass!1", List.of(), "");
        PasswordEntry e4 = PasswordEntry.create(PasswordGroup.INTERNET_ID, "https://gitlab.com", "alice", "sharedpass!1", List.of(), "");
        PasswordEntry e5 = PasswordEntry.create(PasswordGroup.INTERNET_ID, "https://mail.example.org", "bob", "PairPass#2", List.of(), "");
        PasswordEntry e6 = PasswordEntry.create(PasswordGroup.INTERNET_ID, "https://bank.example.org", "bob", "PairPass#2", List.of(), "");
        PasswordEntry unique = PasswordEntry.create(PasswordGroup.INTERNET_ID, "https://unique.org", "carol", "OnlyOnce$9", List.of(), "");

        List<PasswordEntry> all = List.of(e1, e2, e3, e4, e5, e6, unique);
        List<DuplicateGroup> groups = PasswordAuditService.findDuplicateGroups(all);

        assertEquals(2, groups.size());
        assertEquals(3, groups.get(0).count(), "Largest duplicate group should be ordered first");
        assertEquals(2, groups.get(1).count());

        Map<String, List<PasswordEntry>> byId = PasswordAuditService.buildDuplicateEntryMap(all);
        assertEquals(5, byId.size());
        assertEquals(3, byId.get(e1.id()).size());
        assertEquals(3, byId.get(e2.id()).size());
        assertEquals(3, byId.get(e3.id()).size());
        assertEquals(2, byId.get(e5.id()).size());
        assertEquals(2, byId.get(e6.id()).size());
        assertFalse(byId.containsKey(e4.id()), "Different casing must not be treated as duplicate");
        assertFalse(byId.containsKey(unique.id()), "Unique password must not be flagged");
    }

    @Test
    void computesSha1AndParsesHibpRangeResponsesIgnoringPadding() {
        // Known NIST/HIBP test vector: SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        String hash = PasswordAuditService.sha1Hex("password");
        assertEquals("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", hash);

        String body = """
                003D68EB55068C33ACE09247EE4C639306B:3\r
                1E4C9B93F3F0682250B6CF8331B7EE68FD8:9876543\r
                AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r
                MALFORMED_LINE_WITHOUT_COLON\r
                BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:notanumber\r
                """;

        assertEquals(9_876_543L, PasswordAuditService.parseRangeResponse(body, hash.substring(5)));
        assertEquals(9_876_543L, PasswordAuditService.parseRangeResponse(body, hash.substring(5).toLowerCase()));
        assertEquals(0L, PasswordAuditService.parseRangeResponse(body, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                "HIBP Add-Padding lines with :0 count must be treated as safe");
        assertEquals(0L, PasswordAuditService.parseRangeResponse(body, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"));
        assertEquals(0L, PasswordAuditService.parseRangeResponse(body, "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"));
    }

    @Test
    void checksBreachesViaKAnonymityDeduplicatesRequestsAndCachesResults() throws Exception {
        String leakedPassword = "password";
        String leakedHash = PasswordAuditService.sha1Hex(leakedPassword);
        String leakedPrefix = leakedHash.substring(0, 5);
        String leakedSuffix = leakedHash.substring(5);

        String safePassword = "VeryStrong#UniquePassword!2026";
        String safeHash = PasswordAuditService.sha1Hex(safePassword);
        String safePrefix = safeHash.substring(0, 5);
        String safeSuffix = safeHash.substring(5);

        Map<String, AtomicInteger> hitsByPrefix = new ConcurrentHashMap<>();
        AtomicBoolean sawPaddingHeader = new AtomicBoolean(false);
        List<String> requestedPaths = new ArrayList<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/range/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            synchronized (requestedPaths) {
                requestedPaths.add(path);
            }
            if ("true".equalsIgnoreCase(exchange.getRequestHeaders().getFirst("Add-Padding"))) {
                sawPaddingHeader.set(true);
            }
            String prefix = path.substring("/range/".length());
            hitsByPrefix.computeIfAbsent(prefix, k -> new AtomicInteger()).incrementAndGet();

            String payload;
            if (prefix.equals(leakedPrefix)) {
                payload = leakedSuffix + ":42100\r\n" + "00000000000000000000000000000000000:0\r\n";
            } else {
                payload = safeSuffix + ":0\r\n";
            }
            byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/plain");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();

        try {
            URI baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/range/");
            PasswordAuditService service = new PasswordAuditService(baseUri, HttpClient.newHttpClient(), false);

            // Two entries share leakedPassword -> only ONE request for leakedPrefix!
            List<PasswordEntry> entries = List.of(
                    PasswordEntry.create(PasswordGroup.INTERNET_ID, "https://a.example.com", "u1", leakedPassword, List.of(), ""),
                    PasswordEntry.create(PasswordGroup.INTERNET_ID, "https://b.example.com", "u2", leakedPassword, List.of(), ""),
                    PasswordEntry.create(PasswordGroup.INTERNET_ID, "https://c.example.com", "u3", safePassword, List.of(), "")
            );

            BreachAuditReport report = service.checkBreaches(entries, Map.of(), false, () -> false, null);

            assertFalse(report.cancelled());
            assertEquals(0, report.failedPrefixes());
            assertEquals(2, report.checkedUniquePasswords());
            assertEquals(1, report.compromisedUniquePasswords());
            assertTrue(sawPaddingHeader.get(), "Add-Padding: true header must be sent");

            for (String path : requestedPaths) {
                String sent = path.substring("/range/".length());
                assertEquals(5, sent.length(), "Only 5-character SHA-1 prefix must be transmitted: " + sent);
            }
            assertEquals(1, hitsByPrefix.get(leakedPrefix).get(), "Duplicate passwords must reuse single prefix request");
            assertEquals(1, hitsByPrefix.get(safePrefix).get());

            BreachResult leakedRes = report.resultsByHash().get(leakedHash);
            assertEquals(BreachState.COMPROMISED, leakedRes.state());
            assertEquals(42_100L, leakedRes.breachCount());

            BreachResult safeRes = report.resultsByHash().get(safeHash);
            assertEquals(BreachState.SAFE, safeRes.state());
            assertEquals(0L, safeRes.breachCount());

            // Second call with existing cache and forceRefresh=false must make zero HTTP requests
            BreachAuditReport cachedReport = service.checkBreaches(entries, report.resultsByHash(), false, () -> false, null);
            assertEquals(1, hitsByPrefix.get(leakedPrefix).get());
            assertEquals(1, hitsByPrefix.get(safePrefix).get());
            assertEquals(1, cachedReport.compromisedUniquePasswords());

            // Third call with forceRefresh=true must re-query server
            service.checkBreaches(entries, report.resultsByHash(), true, () -> false, null);
            assertEquals(2, hitsByPrefix.get(leakedPrefix).get());
            assertEquals(2, hitsByPrefix.get(safePrefix).get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void handlesPartialErrorsAndCancellationSafely() throws Exception {
        String okPassword = "OkPassword!1";
        String okHash = PasswordAuditService.sha1Hex(okPassword);
        String okPrefix = okHash.substring(0, 5);

        String errPassword = "ErrPassword!2";
        String errHash = PasswordAuditService.sha1Hex(errPassword);
        String errPrefix = errHash.substring(0, 5);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/range/", exchange -> {
            String prefix = exchange.getRequestURI().getPath().substring("/range/".length());
            if (prefix.equals(errPrefix)) {
                exchange.sendResponseHeaders(503, -1);
                exchange.close();
                return;
            }
            byte[] bytes = "11111111111111111111111111111111111:1\r\n".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();

        try {
            URI baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/range/");
            PasswordAuditService service = new PasswordAuditService(baseUri, HttpClient.newHttpClient(), false);

            List<PasswordEntry> entries = List.of(
                    PasswordEntry.create(PasswordGroup.INTERNET_ID, "https://ok.example", "u", okPassword, List.of(), ""),
                    PasswordEntry.create(PasswordGroup.INTERNET_ID, "https://err.example", "u", errPassword, List.of(), "")
            );

            BreachAuditReport report = service.checkBreaches(entries, Map.of(), false, () -> false, null);
            assertFalse(report.cancelled());
            assertEquals(1, report.failedPrefixes());
            assertEquals(1, report.checkedUniquePasswords());
            assertEquals(BreachState.SAFE, report.resultsByHash().get(okHash).state());
            assertEquals(BreachState.ERROR, report.resultsByHash().get(errHash).state());

            // Pre-cancelled run must not perform any requests
            BreachAuditReport cancelledReport = service.checkBreaches(entries, Map.of(), true, () -> true, null);
            assertTrue(cancelledReport.cancelled());
            assertEquals(0, cancelledReport.checkedUniquePasswords());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void checksSinglePasswordViaKAnonymity() throws Exception {
        String leaked = "password123";
        String leakedHash = PasswordAuditService.sha1Hex(leaked);
        String leakedPrefix = leakedHash.substring(0, 5);
        String leakedSuffix = leakedHash.substring(5);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/range/", exchange -> {
            String prefix = exchange.getRequestURI().getPath().substring("/range/".length());
            String body = prefix.equals(leakedPrefix)
                    ? leakedSuffix + ":777\r\n"
                    : "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n";
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();
        try {
            URI baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/range/");
            PasswordAuditService service = new PasswordAuditService(baseUri, HttpClient.newHttpClient(), false);

            BreachResult emptyRes = service.checkPassword("");
            assertEquals(BreachState.NOT_CHECKED, emptyRes.state());

            BreachResult leakedRes = service.checkPassword(leaked);
            assertEquals(BreachState.COMPROMISED, leakedRes.state());
            assertEquals(777L, leakedRes.breachCount());

            BreachResult safeRes = service.checkPassword("X9#mK2!qL7$vR4@nP8&z");
            assertEquals(BreachState.SAFE, safeRes.state());
            assertEquals(0L, safeRes.breachCount());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void enforcesHttpsWhenEnabled() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new PasswordAuditService(URI.create("http://api.pwnedpasswords.com/range/"), HttpClient.newHttpClient(), true)
        );
    }
}
