package com.passhouse.storage;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Manages the 20 standard bundled group icon identifiers and safely downloads/caches
 * user-supplied icons from internet URLs for offline local reuse.
 */
public final class GroupIconStore {

    public static final String CUSTOM_PREFIX = "file:";
    public static final int MAX_ICON_BYTES = 1_048_576;
    public static final List<String> BUILTIN_ICONS = List.of(
            "globe",
            "server",
            "smartphone",
            "folder",
            "lock",
            "shield",
            "bank",
            "credit-card",
            "mail",
            "briefcase",
            "home",
            "cloud",
            "code",
            "gamepad",
            "shopping-bag",
            "music",
            "film",
            "book",
            "heart",
            "key"
    );
    private static final int MAX_REDIRECTS = 3;
    private static final Pattern SAFE_FILENAME = Pattern.compile("^[a-f0-9]{64}\\.(png|jpg|gif|bmp|svg)$");
    private final Path iconsDir;
    private final HttpClient httpClient;
    private final boolean enforcePublicHost;

    public GroupIconStore(Path iconsDir) {
        this(iconsDir, createDefaultClient(), true);
    }

    GroupIconStore(Path iconsDir, HttpClient httpClient, boolean enforcePublicHost) {
        this.iconsDir = Objects.requireNonNull(iconsDir, "iconsDir must not be null").toAbsolutePath().normalize();
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient must not be null");
        this.enforcePublicHost = enforcePublicHost;
    }

    public static Path defaultIconsDir() {
        return VaultStorage.defaultVaultPath().resolveSibling("icons");
    }

    public static GroupIconStore createDefault() {
        return new GroupIconStore(defaultIconsDir());
    }

    public static boolean isCustomIcon(String iconRef) {
        return iconRef != null && iconRef.startsWith(CUSTOM_PREFIX);
    }

    public static boolean isBuiltinIcon(String iconRef) {
        return iconRef != null && BUILTIN_ICONS.contains(iconRef);
    }

    static String detectExtension(byte[] bytes) {
        if (bytes.length >= 8
                && (bytes[0] & 0xFF) == 0x89
                && bytes[1] == 'P' && bytes[2] == 'N' && bytes[3] == 'G'
                && bytes[4] == 0x0D && bytes[5] == 0x0A && bytes[6] == 0x1A && bytes[7] == 0x0A) {
            return "png";
        }
        if (bytes.length >= 3
                && (bytes[0] & 0xFF) == 0xFF
                && (bytes[1] & 0xFF) == 0xD8
                && (bytes[2] & 0xFF) == 0xFF) {
            return "jpg";
        }
        if (bytes.length >= 6
                && bytes[0] == 'G' && bytes[1] == 'I' && bytes[2] == 'F'
                && bytes[3] == '8' && (bytes[4] == '7' || bytes[4] == '9') && bytes[5] == 'a') {
            return "gif";
        }
        if (bytes.length >= 2 && bytes[0] == 'B' && bytes[1] == 'M') {
            return "bmp";
        }
        if (isValidSvg(bytes)) {
            return "svg";
        }
        return null;
    }

    private static boolean isValidSvg(byte[] bytes) {
        String prefix = new String(bytes, 0, Math.min(bytes.length, 512), StandardCharsets.UTF_8).trim();
        if (prefix.startsWith("\uFEFF")) {
            prefix = prefix.substring(1).trim();
        }
        String lower = prefix.toLowerCase(Locale.ROOT);
        if (!lower.contains("<svg")) {
            return false;
        }
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setExpandEntityReferences(false);
            Document doc = factory.newDocumentBuilder().parse(new ByteArrayInputStream(bytes));
            Element root = doc.getDocumentElement();
            if (root == null || !"svg".equalsIgnoreCase(root.getLocalName() != null ? root.getLocalName() : root.getTagName())) {
                return false;
            }
            return root.getElementsByTagName("path").getLength() > 0
                    || root.getElementsByTagName("circle").getLength() > 0
                    || root.getElementsByTagName("rect").getLength() > 0
                    || root.getElementsByTagName("polygon").getLength() > 0
                    || root.getElementsByTagName("polyline").getLength() > 0
                    || root.getElementsByTagName("ellipse").getLength() > 0
                    || root.getElementsByTagName("line").getLength() > 0;
        } catch (Exception e) {
            return false;
        }
    }

    private static URI parseAndValidateUri(String rawUrl) throws IconDownloadException {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new IconDownloadException(ErrorKind.INVALID_URL, "URL is empty");
        }
        URI uri;
        try {
            uri = URI.create(rawUrl.trim());
        } catch (IllegalArgumentException e) {
            throw new IconDownloadException(ErrorKind.INVALID_URL, "Malformed URL", e);
        }
        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("https") && !scheme.equalsIgnoreCase("http"))) {
            throw new IconDownloadException(ErrorKind.INVALID_URL, "Only http and https URLs are supported");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IconDownloadException(ErrorKind.INVALID_URL, "URL host is missing");
        }
        return uri;
    }

    private static void validatePublicHost(URI uri) throws IconDownloadException {
        String host = uri.getHost();
        if ("localhost".equalsIgnoreCase(host) || host.toLowerCase(Locale.ROOT).endsWith(".local")) {
            throw new IconDownloadException(ErrorKind.BLOCKED_HOST, "Local addresses are not allowed");
        }
        try {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            if (addresses.length == 0) {
                throw new IconDownloadException(ErrorKind.NETWORK_ERROR, "Host could not be resolved");
            }
            for (InetAddress address : addresses) {
                if (isPrivateOrLocalAddress(address)) {
                    throw new IconDownloadException(ErrorKind.BLOCKED_HOST, "Private or local network addresses are not allowed");
                }
            }
        } catch (IconDownloadException e) {
            throw e;
        } catch (IOException e) {
            throw new IconDownloadException(ErrorKind.NETWORK_ERROR, e.getMessage(), e);
        }
    }

    private static boolean isPrivateOrLocalAddress(InetAddress addr) {
        if (addr.isAnyLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isMulticastAddress()) {
            return true;
        }
        byte[] raw = addr.getAddress();
        if (raw.length == 4) {
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            // Carrier-grade NAT 100.64.0.0/10
            return b0 == 100 && (b1 & 0xC0) == 64;
        } else if (addr instanceof Inet6Address && raw.length == 16) {
            int firstByte = raw[0] & 0xFF;
            // Unique local addresses fc00::/7
            return (firstByte & 0xFE) == 0xFC;
        }
        return false;
    }

    private static byte[] readBounded(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            total += read;
            if (total > GroupIconStore.MAX_ICON_BYTES) {
                throw new IconDownloadException(ErrorKind.TOO_LARGE, "Icon exceeds 1 MB limit");
            }
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    private static boolean isRedirectStatus(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    private static void closeQuietly(InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
                // Best effort cleanup.
            }
        }
    }

    private static long lastModifiedSafe(Path path) {
        try {
            return Files.getLastModifiedTime(path).toMillis();
        } catch (IOException e) {
            return 0L;
        }
    }

    private static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static HttpClient createDefaultClient() {
        return HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public Path iconsDir() {
        return iconsDir;
    }

    public Optional<Path> resolveLocalIcon(String iconRef) {
        if (!isCustomIcon(iconRef)) {
            return Optional.empty();
        }
        String filename = iconRef.substring(CUSTOM_PREFIX.length());
        if (!SAFE_FILENAME.matcher(filename).matches()) {
            return Optional.empty();
        }
        Path candidate = iconsDir.resolve(filename).normalize();
        if (!candidate.startsWith(iconsDir) || !Files.isRegularFile(candidate)) {
            return Optional.empty();
        }
        return Optional.of(candidate);
    }

    public List<String> listCustomIcons() {
        if (!Files.isDirectory(iconsDir)) {
            return List.of();
        }
        try (Stream<Path> stream = Files.list(iconsDir)) {
            List<Path> files = stream
                    .filter(Files::isRegularFile)
                    .filter(p -> SAFE_FILENAME.matcher(p.getFileName().toString()).matches())
                    .sorted(Comparator.comparingLong(GroupIconStore::lastModifiedSafe).reversed())
                    .toList();
            List<String> result = new ArrayList<>(files.size());
            for (Path file : files) {
                result.add(CUSTOM_PREFIX + file.getFileName().toString());
            }
            return List.copyOf(result);
        } catch (IOException e) {
            return List.of();
        }
    }

    public String downloadFromUrl(String rawUrl) throws IconDownloadException {
        URI currentUri = parseAndValidateUri(rawUrl);

        for (int redirectCount = 0; true; redirectCount++) {
            if (enforcePublicHost) {
                validatePublicHost(currentUri);
            }

            HttpRequest request = HttpRequest.newBuilder(currentUri)
                    .timeout(Duration.ofSeconds(10))
                    .header("User-Agent", "PasswordManager/1.0")
                    .header("Accept", "image/svg+xml,image/png,image/jpeg,image/gif,image/bmp,*/*;q=0.5")
                    .GET()
                    .build();

            HttpResponse<InputStream> response;
            try {
                response = httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IconDownloadException(ErrorKind.NETWORK_ERROR, "Download interrupted", e);
            } catch (IOException e) {
                throw new IconDownloadException(ErrorKind.NETWORK_ERROR, e.getMessage(), e);
            }

            int status = response.statusCode();
            if (isRedirectStatus(status)) {
                closeQuietly(response.body());
                if (redirectCount == MAX_REDIRECTS) {
                    throw new IconDownloadException(ErrorKind.HTTP_ERROR, "Too many redirects");
                }
                String location = response.headers().firstValue("Location").orElse("");
                if (location.isBlank()) {
                    throw new IconDownloadException(ErrorKind.HTTP_ERROR, "Missing redirect location");
                }
                try {
                    URI resolved = currentUri.resolve(location.trim());
                    currentUri = parseAndValidateUri(resolved.toString());
                } catch (IllegalArgumentException e) {
                    throw new IconDownloadException(ErrorKind.INVALID_URL, "Invalid redirect URL", e);
                }
                continue;
            }

            if (status < 200 || status >= 300) {
                closeQuietly(response.body());
                throw new IconDownloadException(ErrorKind.HTTP_ERROR, "HTTP " + status);
            }

            Optional<String> contentLengthHeader = response.headers().firstValue("Content-Length");
            if (contentLengthHeader.isPresent()) {
                try {
                    long declared = Long.parseLong(contentLengthHeader.get().trim());
                    if (declared > MAX_ICON_BYTES) {
                        closeQuietly(response.body());
                        throw new IconDownloadException(ErrorKind.TOO_LARGE, "Icon exceeds 1 MB limit");
                    }
                } catch (NumberFormatException ignored) {
                    // Fall through to bounded stream reading.
                }
            }

            byte[] bytes;
            try (InputStream body = response.body()) {
                bytes = readBounded(body);
            } catch (IconDownloadException e) {
                throw e;
            } catch (IOException e) {
                throw new IconDownloadException(ErrorKind.NETWORK_ERROR, e.getMessage(), e);
            }

            return saveIconBytes(bytes);
        }
    }

    public String saveIconBytes(byte[] bytes) throws IconDownloadException {
        if (bytes == null || bytes.length == 0) {
            throw new IconDownloadException(ErrorKind.UNSUPPORTED_FORMAT, "Empty icon data");
        }
        if (bytes.length > MAX_ICON_BYTES) {
            throw new IconDownloadException(ErrorKind.TOO_LARGE, "Icon exceeds 1 MB limit");
        }

        String extension = detectExtension(bytes);
        if (extension == null) {
            throw new IconDownloadException(ErrorKind.UNSUPPORTED_FORMAT, "Unsupported image format");
        }

        String hash = sha256Hex(bytes);
        String filename = hash + "." + extension;
        Path target = iconsDir.resolve(filename).normalize();
        try {
            VaultStorage.writeAtomically(target, bytes);
        } catch (IOException e) {
            throw new IconDownloadException(ErrorKind.NETWORK_ERROR, e.getMessage(), e);
        }
        return CUSTOM_PREFIX + filename;
    }

    public enum ErrorKind {
        INVALID_URL,
        BLOCKED_HOST,
        HTTP_ERROR,
        TOO_LARGE,
        UNSUPPORTED_FORMAT,
        NETWORK_ERROR
    }

    public static final class IconDownloadException extends IOException {
        private final ErrorKind kind;

        public IconDownloadException(ErrorKind kind, String message) {
            super(message);
            this.kind = kind;
        }

        public IconDownloadException(ErrorKind kind, String message, Throwable cause) {
            super(message, cause);
            this.kind = kind;
        }

        public ErrorKind kind() {
            return kind;
        }
    }
}
