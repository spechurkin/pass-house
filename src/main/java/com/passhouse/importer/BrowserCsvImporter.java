package com.passhouse.importer;

import com.passhouse.model.DomainNormalizer;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

public final class BrowserCsvImporter {

    private static final List<String> PRIMARY_URL_HEADERS = List.of(
            "url", "loginuri", "uri", "origin", "website", "websiteaddress", "webaddress",
            "site", "siteurl", "address", "domain", "host", "hostname", "link", "сайт", "адрес"
    );
    private static final List<String> SECONDARY_URL_HEADERS = List.of(
            "formactionorigin", "originurl", "signonrealm"
    );
    private static final List<String> TITLE_HEADERS = List.of(
            "name", "title", "sitename", "label", "service", "accountname", "название"
    );
    private static final List<String> USERNAME_HEADERS = List.of(
            "username", "loginusername", "login", "user", "userid", "email", "account",
            "useremail", "loginname", "логин", "пользователь", "имяпользователя"
    );
    private static final List<String> PASSWORD_HEADERS = List.of(
            "password", "loginpassword", "pass", "pwd", "passwd", "secret", "пароль"
    );
    private static final List<String> NOTE_HEADERS = List.of(
            "note", "notes", "comment", "comments", "extra", "description", "httprealm", "заметка", "примечание"
    );
    private static final List<String> TAG_HEADERS = List.of(
            "tags", "tag", "category", "categories", "grouping", "folder", "group", "тэги", "теги", "категория"
    );

    private static String decodeText(byte[] rawBytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(rawBytes))
                    .toString();
        } catch (CharacterCodingException e) {
            // Fallback for Windows-1251 CSV exports (e.g., localized Excel re-saves).
            return Charset.forName("windows-1251").decode(ByteBuffer.wrap(rawBytes)).toString();
        }
    }

    private static String stripBom(String text) {
        return !text.isEmpty() && text.charAt(0) == '\uFEFF' ? text.substring(1) : text;
    }

    private static char detectDelimiter(String text) {
        String firstLine = firstNonEmptyLine(text);
        int commas = countOutsideQuotes(firstLine, ',');
        int semicolons = countOutsideQuotes(firstLine, ';');
        int tabs = countOutsideQuotes(firstLine, '\t');

        if (tabs > commas && tabs > semicolons) {
            return '\t';
        }
        if (semicolons > commas) {
            return ';';
        }
        return ',';
    }

    private static String firstNonEmptyLine(String text) {
        int start = 0;
        while (start < text.length()) {
            int nl = text.indexOf('\n', start);
            int end = nl < 0 ? text.length() : nl;
            String line = text.substring(start, end).trim();
            if (!line.isEmpty()) {
                return line;
            }
            if (nl < 0) {
                break;
            }
            start = nl + 1;
        }
        return "";
    }

    private static int countOutsideQuotes(String line, char target) {
        boolean inQuotes = false;
        int count = 0;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (ch == '"') {
                if (inQuotes && i + 1 < line.length() && line.charAt(i + 1) == '"') {
                    i++;
                } else {
                    inQuotes = !inQuotes;
                }
            } else if (!inQuotes && ch == target) {
                count++;
            }
        }
        return count;
    }

    private static List<List<String>> unwrapDoubleQuotedRowsIfNeeded(List<List<String>> rows) {
        List<List<String>> nonBlank = removeBlankRows(rows);
        if (nonBlank.isEmpty()) {
            return nonBlank;
        }
        boolean allSingleColumn = true;
        for (List<String> row : nonBlank) {
            if (row.size() != 1) {
                allSingleColumn = false;
                break;
            }
        }
        if (!allSingleColumn) {
            return nonBlank;
        }

        String firstInner = nonBlank.getFirst().getFirst();
        char innerDelimiter = detectDelimiter(firstInner);
        if (countOutsideQuotes(firstInner, innerDelimiter) == 0) {
            return nonBlank;
        }

        List<List<String>> unwrapped = new ArrayList<>(nonBlank.size());
        for (List<String> row : nonBlank) {
            List<List<String>> parsedInner = parseRows(row.getFirst(), innerDelimiter);
            unwrapped.addAll(parsedInner);
        }
        return unwrapped;
    }

    private static List<List<String>> parseRows(String text, char delimiter) {
        List<List<String>> rows = new ArrayList<>();
        List<String> currentRow = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean inQuotes = false;
        int len = text.length();

        for (int i = 0; i < len; i++) {
            char ch = text.charAt(i);
            if (inQuotes) {
                if (ch == '"') {
                    if (i + 1 < len && text.charAt(i + 1) == '"') {
                        field.append('"');
                        i++;
                    } else {
                        inQuotes = false;
                    }
                } else {
                    field.append(ch);
                }
            } else {
                if (ch == '"' && field.isEmpty()) {
                    inQuotes = true;
                } else if (ch == delimiter) {
                    currentRow.add(field.toString());
                    field.setLength(0);
                } else if (ch == '\r') {
                    if (i + 1 < len && text.charAt(i + 1) == '\n') {
                        i++;
                    }
                    currentRow.add(field.toString());
                    field.setLength(0);
                    rows.add(currentRow);
                    currentRow = new ArrayList<>();
                } else if (ch == '\n') {
                    currentRow.add(field.toString());
                    field.setLength(0);
                    rows.add(currentRow);
                    currentRow = new ArrayList<>();
                } else {
                    field.append(ch);
                }
            }
        }

        if (!field.isEmpty() || !currentRow.isEmpty()) {
            currentRow.add(field.toString());
            rows.add(currentRow);
        }
        return rows;
    }

    private static List<List<String>> removeBlankRows(List<List<String>> rows) {
        List<List<String>> filtered = new ArrayList<>(rows.size());
        for (List<String> row : rows) {
            boolean hasText = false;
            for (String cell : row) {
                if (cell != null && !cell.isBlank()) {
                    hasText = true;
                    break;
                }
            }
            if (hasText) {
                filtered.add(row);
            }
        }
        return filtered;
    }

    private static ColumnMap detectHeaderMap(List<String> firstRow) {
        Map<String, Integer> normalizedHeaders = new LinkedHashMap<>();
        for (int i = 0; i < firstRow.size(); i++) {
            String key = normalizeHeader(firstRow.get(i));
            if (!key.isEmpty()) {
                normalizedHeaders.putIfAbsent(key, i);
            }
        }

        int passwordIdx = findHeader(normalizedHeaders, PASSWORD_HEADERS);
        int primaryUrlIdx = findHeader(normalizedHeaders, PRIMARY_URL_HEADERS);
        int secondaryUrlIdx = findHeader(normalizedHeaders, SECONDARY_URL_HEADERS);
        int titleIdx = findHeader(normalizedHeaders, TITLE_HEADERS);
        int usernameIdx = findHeader(normalizedHeaders, USERNAME_HEADERS);
        int noteIdx = findHeader(normalizedHeaders, NOTE_HEADERS);
        int tagsIdx = findHeader(normalizedHeaders, TAG_HEADERS);

        boolean hasRecognizedHeader = passwordIdx >= 0
                && (primaryUrlIdx >= 0 || secondaryUrlIdx >= 0 || titleIdx >= 0 || usernameIdx >= 0);
        if (!hasRecognizedHeader) {
            return null;
        }
        return new ColumnMap(primaryUrlIdx, secondaryUrlIdx, titleIdx, usernameIdx, passwordIdx, noteIdx, tagsIdx);
    }

    private static ColumnMap inferHeaderlessMap(List<String> firstRow) {
        if (firstRow.size() >= 4 && looksLikeUrlCell(firstRow.get(1))) {
            int noteIdx = firstRow.size() >= 5 ? 4 : -1;
            return new ColumnMap(1, -1, 0, 2, 3, noteIdx, -1);
        }
        if (firstRow.size() >= 3) {
            int noteIdx = firstRow.size() >= 4 ? 3 : -1;
            return new ColumnMap(0, -1, -1, 1, 2, noteIdx, -1);
        }
        return new ColumnMap(0, -1, -1, -1, firstRow.size() > 1 ? 1 : -1, -1, -1);
    }

    private static boolean looksLikeUrlCell(String value) {
        if (value == null) {
            return false;
        }
        String lower = value.trim().toLowerCase(Locale.ROOT);
        return lower.startsWith("http://")
                || lower.startsWith("https://")
                || lower.startsWith("android://")
                || lower.startsWith("ios://")
                || lower.contains(".");
    }

    private static String normalizeHeader(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.trim()
                .toLowerCase(Locale.ROOT)
                .replaceAll("[\\s_\\-.]+", "");
    }

    private static int findHeader(Map<String, Integer> headers, List<String> candidates) {
        for (String candidate : candidates) {
            Integer idx = headers.get(candidate);
            if (idx != null) {
                return idx;
            }
        }
        return -1;
    }

    private static String cell(List<String> row, int index) {
        if (index < 0 || index >= row.size()) {
            return "";
        }
        String value = row.get(index);
        return value == null ? "" : value;
    }

    public CsvImportResult importFile(Path csvPath) throws IOException {
        byte[] rawBytes = Files.readAllBytes(csvPath);
        String content = decodeText(rawBytes);
        return importString(content);
    }

    public CsvImportResult importString(String csvContent) {
        if (csvContent == null || csvContent.isBlank()) {
            return new CsvImportResult(List.of(), 0);
        }
        String text = stripBom(csvContent);
        char delimiter = detectDelimiter(text);
        List<List<String>> rows = parseRows(text, delimiter);
        rows = unwrapDoubleQuotedRowsIfNeeded(rows);
        rows = removeBlankRows(rows);
        if (rows.isEmpty()) {
            return new CsvImportResult(List.of(), 0);
        }

        ColumnMap headerMap = detectHeaderMap(rows.getFirst());
        int startRow;
        if (headerMap != null) {
            startRow = 1;
        } else {
            headerMap = inferHeaderlessMap(rows.getFirst());
            startRow = 0;
        }

        List<CsvImportResult.ImportedRecord> imported = new ArrayList<>();
        int skipped = 0;
        for (int i = startRow; i < rows.size(); i++) {
            List<String> row = rows.get(i);
            String password = cell(row, headerMap.passwordIdx);
            if (password.isEmpty()) {
                skipped++;
                continue;
            }

            String primaryUrl = cell(row, headerMap.primaryUrlIdx).trim();
            String secondaryUrl = cell(row, headerMap.secondaryUrlIdx).trim();
            String title = cell(row, headerMap.titleIdx).trim();
            String chosenUrl = !primaryUrl.isEmpty() ? primaryUrl : (!secondaryUrl.isEmpty() ? secondaryUrl : title);
            String domain = DomainNormalizer.extractDomain(chosenUrl);
            if (domain.isBlank() && !title.isEmpty()) {
                domain = DomainNormalizer.extractDomain(title);
            }
            if (domain.isBlank()) {
                skipped++;
                continue;
            }

            String username = cell(row, headerMap.usernameIdx).trim();
            String note = cell(row, headerMap.noteIdx).trim();
            List<String> tags = DomainNormalizer.parseTags(cell(row, headerMap.tagsIdx));

            imported.add(new CsvImportResult.ImportedRecord(chosenUrl, domain, username, password, tags, note));
        }

        return new CsvImportResult(List.copyOf(imported), skipped);
    }

    private record ColumnMap(
            int primaryUrlIdx,
            int secondaryUrlIdx,
            int titleIdx,
            int usernameIdx,
            int passwordIdx,
            int noteIdx,
            int tagsIdx
    ) {
    }
}
