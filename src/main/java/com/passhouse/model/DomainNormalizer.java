package com.passhouse.model;

import java.net.URI;
import java.util.*;

public final class DomainNormalizer {

    private DomainNormalizer() {
    }

    public static String extractDomain(String rawUrlOrDomain) {
        if (rawUrlOrDomain == null) {
            return "";
        }
        String trimmed = rawUrlOrDomain.trim();
        if (trimmed.isEmpty()) {
            return "";
        }

        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.startsWith("android://") || lower.startsWith("ios://")) {
            return extractMobileAppDomain(trimmed);
        }

        String candidate = trimmed;
        boolean hasScheme = trimmed.contains("://");
        if (!hasScheme) {
            if (trimmed.indexOf(' ') >= 0) {
                return trimmed;
            }
            if (looksLikeHostOrUrl(trimmed)) {
                candidate = "https://" + trimmed;
            } else {
                return trimmed;
            }
        }

        String host = parseHost(candidate);
        if (host == null || host.isBlank()) {
            return trimmed;
        }
        return normalizeHost(host);
    }

    public static String classifyGroupId(String rawUrlOrDomain) {
        if (rawUrlOrDomain == null || rawUrlOrDomain.isBlank()) {
            return PasswordGroup.INTERNET_ID;
        }
        String trimmed = rawUrlOrDomain.trim();
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.startsWith("android://") || lower.startsWith("ios://")) {
            return PasswordGroup.PHONE_ID;
        }

        String host = extractDomain(trimmed).toLowerCase(Locale.ROOT);
        if (isLocalHost(host)) {
            return PasswordGroup.LOCAL_ID;
        }
        return PasswordGroup.INTERNET_ID;
    }

    public static List<String> parseTags(String rawTags) {
        if (rawTags == null || rawTags.isBlank()) {
            return List.of();
        }
        String[] parts = rawTags.split("[,;]");
        return normalizeTags(List.of(parts));
    }

    public static List<String> normalizeTags(Collection<String> rawTags) {
        if (rawTags == null || rawTags.isEmpty()) {
            return List.of();
        }
        Map<String, String> unique = new LinkedHashMap<>();
        for (String tag : rawTags) {
            if (tag == null) {
                continue;
            }
            String cleaned = tag.trim();
            while (cleaned.startsWith("#")) {
                cleaned = cleaned.substring(1).trim();
            }
            cleaned = cleaned.replaceAll("\\s+", " ");
            if (cleaned.isEmpty()) {
                continue;
            }
            unique.putIfAbsent(cleaned.toLowerCase(Locale.ROOT), cleaned);
        }
        return List.copyOf(new ArrayList<>(unique.values()));
    }

    private static String extractMobileAppDomain(String uri) {
        int schemeEnd = uri.indexOf("://");
        String rest = uri.substring(schemeEnd + 3);
        int slashIdx = rest.indexOf('/');
        if (slashIdx >= 0) {
            rest = rest.substring(0, slashIdx);
        }
        int atIdx = rest.lastIndexOf('@');
        if (atIdx >= 0 && atIdx + 1 < rest.length()) {
            rest = rest.substring(atIdx + 1);
        }
        return rest.trim().toLowerCase(Locale.ROOT);
    }

    private static boolean looksLikeHostOrUrl(String value) {
        String lower = value.toLowerCase(Locale.ROOT);
        return lower.equals("localhost")
                || lower.startsWith("localhost:")
                || lower.startsWith("localhost/")
                || value.indexOf('.') > 0
                || (value.startsWith("[") && value.contains("]"));
    }

    private static String parseHost(String urlWithScheme) {
        try {
            URI uri = URI.create(urlWithScheme);
            if (uri.getHost() != null && !uri.getHost().isBlank()) {
                return uri.getHost();
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to lenient authority parsing for non-RFC characters in browser exports.
        }

        int schemeIdx = urlWithScheme.indexOf("://");
        if (schemeIdx < 0) {
            return null;
        }
        String rest = urlWithScheme.substring(schemeIdx + 3);
        int end = rest.length();
        for (int i = 0; i < rest.length(); i++) {
            char ch = rest.charAt(i);
            if (ch == '/' || ch == '?' || ch == '#') {
                end = i;
                break;
            }
        }
        String authority = rest.substring(0, end);
        int atIdx = authority.lastIndexOf('@');
        if (atIdx >= 0) {
            authority = authority.substring(atIdx + 1);
        }
        if (authority.startsWith("[")) {
            int closeBracket = authority.indexOf(']');
            return closeBracket > 0 ? authority.substring(0, closeBracket + 1) : authority;
        }
        int colonIdx = authority.indexOf(':');
        return colonIdx >= 0 ? authority.substring(0, colonIdx) : authority;
    }

    private static String normalizeHost(String host) {
        String normalized = host.trim().toLowerCase(Locale.ROOT);
        while (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        if (normalized.startsWith("www.") && normalized.indexOf('.', 4) > 0) {
            normalized = normalized.substring(4);
        }
        return normalized;
    }

    private static boolean isLocalHost(String host) {
        if (host.isEmpty()) {
            return false;
        }
        if (host.equals("localhost")
                || host.equals("::1")
                || host.equals("[::1]")
                || host.endsWith(".local")
                || host.endsWith(".lan")
                || host.endsWith(".home")
                || host.endsWith(".internal")) {
            return true;
        }
        String[] octets = host.split("\\.");
        if (octets.length != 4) {
            return false;
        }
        int[] nums = new int[4];
        for (int i = 0; i < 4; i++) {
            try {
                int v = Integer.parseInt(octets[i]);
                if (v < 0 || v > 255) {
                    return false;
                }
                nums[i] = v;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return nums[0] == 10
                || nums[0] == 127
                || (nums[0] == 192 && nums[1] == 168)
                || (nums[0] == 172 && nums[1] >= 16 && nums[1] <= 31)
                || (nums[0] == 169 && nums[1] == 254);
    }
}
