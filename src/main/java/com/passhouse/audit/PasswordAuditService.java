package com.passhouse.audit;

import com.passhouse.model.PasswordEntry;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

/**
 * Performs local duplicate-password detection and privacy-preserving breach checks
 * via the Have I Been Pwned Pwned Passwords k-Anonymity range API.
 *
 * <p>Only the first 5 uppercase hex characters of each password's SHA-1 digest are sent
 * over HTTPS (with {@code Add-Padding: true}); plaintext passwords and full hashes never
 * leave the local device.
 */
public final class PasswordAuditService {

    public static final URI DEFAULT_HIBP_RANGE_URI = URI.create("https://api.pwnedpasswords.com/range/");
    static final int MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
    private static final int MAX_CONCURRENT_REQUESTS = 4;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(15);
    private static final Pattern PREFIX_PATTERN = Pattern.compile("^[0-9A-F]{5}$");
    private static final HexFormat UPPER_HEX = HexFormat.of().withUpperCase();

    private static final Comparator<PasswordEntry> ENTRY_ORDER = Comparator
            .comparing(PasswordEntry::domain, String.CASE_INSENSITIVE_ORDER)
            .thenComparing(PasswordEntry::username, String.CASE_INSENSITIVE_ORDER)
            .thenComparing(PasswordEntry::id);
    private final URI rangeBaseUri;
    private final HttpClient httpClient;
    private final boolean enforceHttps;

    public PasswordAuditService() {
        this(DEFAULT_HIBP_RANGE_URI, createDefaultClient(), true);
    }

    PasswordAuditService(URI rangeBaseUri, HttpClient httpClient, boolean enforceHttps) {
        Objects.requireNonNull(rangeBaseUri, "rangeBaseUri must not be null");
        Objects.requireNonNull(httpClient, "httpClient must not be null");
        if (enforceHttps && !"https".equalsIgnoreCase(rangeBaseUri.getScheme())) {
            throw new IllegalArgumentException("HIBP endpoint must use HTTPS");
        }
        String raw = rangeBaseUri.toString();
        this.rangeBaseUri = raw.endsWith("/") ? rangeBaseUri : URI.create(raw + "/");
        this.httpClient = httpClient;
        this.enforceHttps = enforceHttps;
    }

    public static List<DuplicateGroup> findDuplicateGroups(Collection<PasswordEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            return List.of();
        }
        Map<String, List<PasswordEntry>> byPassword = new LinkedHashMap<>();
        for (PasswordEntry entry : entries) {
            if (entry == null) {
                continue;
            }
            byPassword.computeIfAbsent(entry.password(), ignored -> new ArrayList<>()).add(entry);
        }
        List<DuplicateGroup> groups = new ArrayList<>();
        for (List<PasswordEntry> groupEntries : byPassword.values()) {
            if (groupEntries.size() >= 2) {
                groupEntries.sort(ENTRY_ORDER);
                groups.add(new DuplicateGroup(groupEntries));
            }
        }
        groups.sort(Comparator
                .comparingInt(DuplicateGroup::count).reversed()
                .thenComparing(g -> g.entries().getFirst().domain(), String.CASE_INSENSITIVE_ORDER)
                .thenComparing(g -> g.entries().getFirst().username(), String.CASE_INSENSITIVE_ORDER));
        return List.copyOf(groups);
    }

    public static Map<String, List<PasswordEntry>> buildDuplicateEntryMap(Collection<PasswordEntry> entries) {
        List<DuplicateGroup> groups = findDuplicateGroups(entries);
        if (groups.isEmpty()) {
            return Map.of();
        }
        Map<String, List<PasswordEntry>> byEntryId = new LinkedHashMap<>();
        for (DuplicateGroup group : groups) {
            for (PasswordEntry entry : group.entries()) {
                byEntryId.put(entry.id(), group.entries());
            }
        }
        return Map.copyOf(byEntryId);
    }

    public static String sha1Hex(String password) {
        Objects.requireNonNull(password, "password must not be null");
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
            return UPPER_HEX.formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 algorithm unavailable", e);
        }
    }

    static long parseRangeResponse(String responseBody, String expectedSuffix) {
        if (responseBody == null || responseBody.isEmpty() || expectedSuffix == null || expectedSuffix.isBlank()) {
            return 0;
        }
        String target = expectedSuffix.trim().toUpperCase(Locale.ROOT);
        int start = 0;
        int len = responseBody.length();
        while (start < len) {
            int end = responseBody.indexOf('\n', start);
            if (end < 0) {
                end = len;
            }
            int lineEnd = (end > start && responseBody.charAt(end - 1) == '\r') ? end - 1 : end;
            if (lineEnd > start) {
                int colon = responseBody.indexOf(':', start);
                if (colon > start && colon < lineEnd) {
                    String suffix = responseBody.substring(start, colon).trim();
                    if (suffix.equalsIgnoreCase(target)) {
                        String countStr = responseBody.substring(colon + 1, lineEnd).trim();
                        try {
                            long count = Long.parseLong(countStr);
                            return Math.max(0, count);
                        } catch (NumberFormatException ignored) {
                            return 0;
                        }
                    }
                }
            }
            start = end + 1;
        }
        return 0;
    }

    private static byte[] readBounded(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(32_768);
        byte[] buffer = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            total += read;
            if (total > PasswordAuditService.MAX_RESPONSE_BYTES) {
                throw new IOException("HIBP response exceeded safety size limit");
            }
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    private static void closeQuietly(InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
                // Best-effort stream cleanup.
            }
        }
    }

    private static HttpClient createDefaultClient() {
        return HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public BreachResult checkPassword(String password) {
        if (password == null || password.isEmpty()) {
            return BreachResult.notChecked();
        }
        String hash = sha1Hex(password);
        String prefix = hash.substring(0, 5);
        String suffix = hash.substring(5);
        try {
            String rangeBody = fetchRange(prefix);
            long count = parseRangeResponse(rangeBody, suffix);
            return count > 0 ? BreachResult.compromised(count) : BreachResult.safe();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return BreachResult.notChecked();
        } catch (IOException e) {
            return BreachResult.error();
        }
    }

    public BreachAuditReport checkBreaches(
            Collection<PasswordEntry> entries,
            Map<String, BreachResult> existingCache,
            boolean forceRefresh,
            BooleanSupplier isCancelled,
            ProgressListener progressListener
    ) {
        BooleanSupplier cancelCheck = isCancelled != null ? isCancelled : () -> false;
        ProgressListener progress = progressListener != null ? progressListener : (done, total) -> {
        };

        Map<String, BreachResult> results = new ConcurrentHashMap<>();
        if (existingCache != null) {
            existingCache.forEach((hash, res) -> {
                if (hash != null && res != null && res.isDefinitive()) {
                    results.put(hash, res);
                }
            });
        }

        if (entries == null || entries.isEmpty()) {
            progress.onProgress(0, 0);
            return new BreachAuditReport(results, 0, 0, 0, cancelCheck.getAsBoolean());
        }

        Map<String, List<String>> hashesByPrefix = new LinkedHashMap<>();
        Map<String, Boolean> seenHashes = new LinkedHashMap<>();
        for (PasswordEntry entry : entries) {
            if (entry == null) {
                continue;
            }
            String hash = sha1Hex(entry.password());
            if (seenHashes.putIfAbsent(hash, Boolean.TRUE) != null) {
                continue;
            }
            BreachResult cached = results.get(hash);
            if (!forceRefresh && cached != null && cached.isDefinitive()) {
                continue;
            }
            String prefix = hash.substring(0, 5);
            hashesByPrefix.computeIfAbsent(prefix, ignored -> new ArrayList<>()).add(hash);
        }

        int totalPrefixes = hashesByPrefix.size();
        progress.onProgress(0, totalPrefixes);

        AtomicInteger completedPrefixes = new AtomicInteger(0);
        AtomicInteger failedPrefixes = new AtomicInteger(0);

        if (totalPrefixes > 0 && !cancelCheck.getAsBoolean()) {
            int threads = Math.min(MAX_CONCURRENT_REQUESTS, totalPrefixes);
            ExecutorService executor = Executors.newFixedThreadPool(threads, r -> {
                Thread t = new Thread(r, "hibp-breach-worker");
                t.setDaemon(true);
                return t;
            });
            try {
                List<Future<?>> futures = new ArrayList<>(totalPrefixes);
                for (Map.Entry<String, List<String>> bucket : hashesByPrefix.entrySet()) {
                    String prefix = bucket.getKey();
                    List<String> bucketHashes = bucket.getValue();
                    futures.add(executor.submit(() -> {
                        if (cancelCheck.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                            return;
                        }
                        try {
                            String rangeBody = fetchRange(prefix);
                            for (String hash : bucketHashes) {
                                String suffix = hash.substring(5);
                                long count = parseRangeResponse(rangeBody, suffix);
                                results.put(hash, count > 0 ? BreachResult.compromised(count) : BreachResult.safe());
                            }
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        } catch (IOException e) {
                            if (!cancelCheck.getAsBoolean()) {
                                failedPrefixes.incrementAndGet();
                                for (String hash : bucketHashes) {
                                    results.put(hash, BreachResult.error());
                                }
                            }
                        } finally {
                            int done = completedPrefixes.incrementAndGet();
                            progress.onProgress(done, totalPrefixes);
                        }
                    }));
                }

                for (Future<?> future : futures) {
                    if (cancelCheck.getAsBoolean()) {
                        executor.shutdownNow();
                        break;
                    }
                    try {
                        future.get();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        executor.shutdownNow();
                        break;
                    } catch (ExecutionException ignored) {
                        // Individual prefix errors are already captured inside the task.
                    }
                }
            } finally {
                executor.shutdownNow();
            }
        }

        int checkedUnique = 0;
        int compromisedUnique = 0;
        for (String hash : seenHashes.keySet()) {
            BreachResult res = results.get(hash);
            if (res != null && res.isDefinitive()) {
                checkedUnique++;
                if (res.isCompromised()) {
                    compromisedUnique++;
                }
            }
        }

        boolean wasCancelled = cancelCheck.getAsBoolean() || Thread.currentThread().isInterrupted();
        return new BreachAuditReport(
                results,
                checkedUnique,
                compromisedUnique,
                failedPrefixes.get(),
                wasCancelled
        );
    }

    private String fetchRange(String prefix) throws IOException, InterruptedException {
        if (!PREFIX_PATTERN.matcher(prefix).matches()) {
            throw new IllegalArgumentException("Invalid SHA-1 prefix");
        }
        URI uri = rangeBaseUri.resolve(prefix);
        if (enforceHttps && !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IOException("Refusing non-HTTPS HIBP request");
        }
        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(REQUEST_TIMEOUT)
                .header("User-Agent", "PasswordManager/1.0")
                .header("Add-Padding", "true")
                .header("Accept", "text/plain")
                .GET()
                .build();

        HttpResponse<InputStream> response = httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
        int status = response.statusCode();
        if (status != 200) {
            closeQuietly(response.body());
            throw new IOException("HIBP API returned HTTP " + status);
        }
        try (InputStream body = response.body()) {
            byte[] bytes = readBounded(body);
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    public enum BreachState {
        NOT_CHECKED,
        SAFE,
        COMPROMISED,
        ERROR
    }

    @FunctionalInterface
    public interface ProgressListener {
        void onProgress(int completedPrefixes, int totalPrefixes);
    }

    public record BreachResult(BreachState state, long breachCount) {

        public BreachResult {
            Objects.requireNonNull(state, "state must not be null");
            if (breachCount < 0) {
                throw new IllegalArgumentException("breachCount must not be negative");
            }
        }

        public static BreachResult notChecked() {
            return new BreachResult(BreachState.NOT_CHECKED, 0);
        }

        public static BreachResult safe() {
            return new BreachResult(BreachState.SAFE, 0);
        }

        public static BreachResult compromised(long count) {
            return new BreachResult(BreachState.COMPROMISED, Math.max(1, count));
        }

        public static BreachResult error() {
            return new BreachResult(BreachState.ERROR, 0);
        }

        public boolean isCompromised() {
            return state == BreachState.COMPROMISED && breachCount > 0;
        }

        public boolean isDefinitive() {
            return state == BreachState.SAFE || state == BreachState.COMPROMISED;
        }
    }

    public record DuplicateGroup(List<PasswordEntry> entries) {

        public DuplicateGroup {
            entries = List.copyOf(entries);
        }

        public int count() {
            return entries.size();
        }
    }

    public record BreachAuditReport(
            Map<String, BreachResult> resultsByHash,
            int checkedUniquePasswords,
            int compromisedUniquePasswords,
            int failedPrefixes,
            boolean cancelled
    ) {
        public BreachAuditReport {
            resultsByHash = Map.copyOf(resultsByHash);
        }
    }
}
