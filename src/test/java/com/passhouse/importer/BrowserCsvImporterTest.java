package com.passhouse.importer;

import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class BrowserCsvImporterTest {

    private final BrowserCsvImporter importer = new BrowserCsvImporter();

    @Test
    void importsProjectSampleDoubleQuotedFirefoxCsv() throws Exception {
        Path sample = Path.of("samples", "пароли — копия.csv");
        CsvImportResult result = importer.importFile(sample);

        assertEquals(0, result.skippedRows());
        assertEquals(3, result.records().size());

        CsvImportResult.ImportedRecord first = result.records().get(0);
        assertEquals("192.168.1.6", first.domain());
        assertEquals("http://192.168.1.6:50080", first.url());
        assertEquals("HOLO", first.username());
        assertEquals("huypizdaMALAFIYA", first.password());
        assertEquals("Windows Device Portal", first.note());

        CsvImportResult.ImportedRecord second = result.records().get(1);
        assertEquals("localhost", second.domain());
        assertEquals("pechurkin", second.username());
        assertEquals("qwerty", second.password());

        CsvImportResult.ImportedRecord third = result.records().get(2);
        assertEquals("192.168.1.2", third.domain());
        assertEquals("", third.username());
        assertEquals("jXB%@nEJ", third.password());
    }

    @Test
    void importsChromeEdgeBraveCsv() {
        String csv = """
                name,url,username,password,note
                GitHub,https://www.github.com/login,octocat,"p,a""ss",Work account
                Android App,android://abc@com.example.messenger/,+79990001122,pin4321,
                """;

        CsvImportResult result = importer.importString(csv);
        assertEquals(0, result.skippedRows());
        assertEquals(2, result.records().size());
        assertEquals("github.com", result.records().get(0).domain());
        assertEquals("p,a\"ss", result.records().get(0).password());
        assertEquals("Work account", result.records().get(0).note());
        assertEquals("com.example.messenger", result.records().get(1).domain());
    }

    @Test
    void importsSafariAndStandardFirefoxCsv() {
        String safari = """
                Title,URL,Username,Password,Notes,OTPAuth
                Mail,https://mail.yandex.ru/auth,user@yandex.ru,SecretPass,Personal,
                """;
        CsvImportResult safariRes = importer.importString(safari);
        assertEquals(1, safariRes.records().size());
        assertEquals("mail.yandex.ru", safariRes.records().getFirst().domain());
        assertEquals("SecretPass", safariRes.records().getFirst().password());

        String firefox = """
                "url","username","password","httpRealm","formActionOrigin","guid"
                "https://reddit.com","redditor","pass#1","","https://reddit.com","{111}"
                """;
        CsvImportResult ffRes = importer.importString(firefox);
        assertEquals(1, ffRes.records().size());
        assertEquals("reddit.com", ffRes.records().getFirst().domain());
    }

    @Test
    void importsSemicolonCsvWithBomAndTagsAndSkipsInvalidRows() {
        String csv = "\uFEFFSite;Login;Password;Tags\n"
                + "https://portal.company.org;admin;Adm!n123;work, infra\n"
                + "https://empty.example.com;nobody;;\n";

        CsvImportResult result = importer.importString(csv);
        assertEquals(1, result.records().size());
        assertEquals(1, result.skippedRows());
        assertEquals("portal.company.org", result.records().getFirst().domain());
        assertEquals(List.of("work", "infra"), result.records().getFirst().tags());
    }

    @Test
    void importsHeaderlessCsvFallback() {
        String csv = "https://example.net,john,hunter2\n";
        CsvImportResult result = importer.importString(csv);
        assertEquals(1, result.records().size());
        assertEquals("example.net", result.records().getFirst().domain());
        assertEquals("john", result.records().getFirst().username());
        assertEquals("hunter2", result.records().getFirst().password());
        assertTrue(result.skippedRows() == 0);
    }
}
