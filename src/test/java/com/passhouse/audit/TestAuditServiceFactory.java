package com.passhouse.audit;

import java.net.URI;
import java.net.http.HttpClient;

public final class TestAuditServiceFactory {

    private TestAuditServiceFactory() {
    }

    public static PasswordAuditService localHttp(URI rangeBaseUri) {
        return new PasswordAuditService(rangeBaseUri, HttpClient.newHttpClient(), false);
    }
}
