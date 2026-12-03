package com.passhouse.importer;

import java.util.List;

public record CsvImportResult(List<ImportedRecord> records, int skippedRows) {

    public record ImportedRecord(
            String url,
            String domain,
            String username,
            String password,
            List<String> tags,
            String note
    ) {
    }
}
