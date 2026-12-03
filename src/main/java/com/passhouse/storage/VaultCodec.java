package com.passhouse.storage;

import com.passhouse.model.PasswordEntry;
import com.passhouse.model.PasswordGroup;
import com.passhouse.model.VaultData;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public final class VaultCodec {

    private static final int PAYLOAD_VERSION_V1 = 1;
    private static final int PAYLOAD_VERSION_CURRENT = 2;
    private static final int MAX_GROUPS = 10_000;
    private static final int MAX_ENTRIES = 1_000_000;
    private static final int MAX_TAGS_PER_ENTRY = 256;
    private static final int MAX_STRING_BYTES = 1_048_576;

    private VaultCodec() {
    }

    public static byte[] encode(VaultData vault) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeInt(PAYLOAD_VERSION_CURRENT);

            List<PasswordGroup> groups = vault.groups();
            out.writeInt(groups.size());
            for (PasswordGroup group : groups) {
                writeString(out, group.id());
                writeString(out, group.customName());
                out.writeBoolean(group.builtin());
                writeString(out, group.icon());
            }

            List<PasswordEntry> entries = vault.entries();
            out.writeInt(entries.size());
            for (PasswordEntry entry : entries) {
                writeString(out, entry.id());
                writeString(out, entry.groupId());
                writeString(out, entry.domain());
                writeString(out, entry.url());
                writeString(out, entry.username());
                writeString(out, entry.password());

                List<String> tags = entry.tags();
                out.writeInt(tags.size());
                for (String tag : tags) {
                    writeString(out, tag);
                }

                writeString(out, entry.note());
                out.writeLong(entry.createdAt());
                out.writeLong(entry.updatedAt());
            }
        }
        return baos.toByteArray();
    }

    public static VaultData decode(byte[] payload) throws IOException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload))) {
            int version = in.readInt();
            if (version != PAYLOAD_VERSION_V1 && version != PAYLOAD_VERSION_CURRENT) {
                throw new IOException("Unsupported vault payload version: " + version);
            }

            int groupCount = readBoundedCount(in, MAX_GROUPS, "group");
            List<PasswordGroup> groups = new ArrayList<>(groupCount);
            for (int i = 0; i < groupCount; i++) {
                String id = readString(in);
                String customName = readString(in);
                boolean builtin = in.readBoolean();
                String icon = version >= PAYLOAD_VERSION_CURRENT
                        ? readString(in)
                        : PasswordGroup.defaultIconFor(id);
                groups.add(new PasswordGroup(id, customName, builtin, icon));
            }

            int entryCount = readBoundedCount(in, MAX_ENTRIES, "entry");
            List<PasswordEntry> entries = new ArrayList<>(entryCount);
            for (int i = 0; i < entryCount; i++) {
                String id = readString(in);
                String groupId = readString(in);
                String domain = readString(in);
                String url = readString(in);
                String username = readString(in);
                String password = readString(in);

                int tagCount = readBoundedCount(in, MAX_TAGS_PER_ENTRY, "tag");
                List<String> tags = new ArrayList<>(tagCount);
                for (int t = 0; t < tagCount; t++) {
                    tags.add(readString(in));
                }

                String note = readString(in);
                long createdAt = in.readLong();
                long updatedAt = in.readLong();

                entries.add(new PasswordEntry(
                        id, groupId, domain, url, username, password, tags, note, createdAt, updatedAt
                ));
            }

            return new VaultData(groups, entries);
        }
    }

    private static int readBoundedCount(DataInputStream in, int max, String label) throws IOException {
        int count = in.readInt();
        if (count < 0 || count > max) {
            throw new IOException("Invalid " + label + " count: " + count);
        }
        return count;
    }

    private static void writeString(DataOutputStream out, String value) throws IOException {
        byte[] bytes = (value == null ? "" : value).getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static String readString(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > MAX_STRING_BYTES) {
            throw new IOException("Invalid string length in vault payload: " + len);
        }
        byte[] bytes = in.readNBytes(len);
        if (bytes.length != len) {
            throw new IOException("Unexpected EOF while reading string");
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }
}
