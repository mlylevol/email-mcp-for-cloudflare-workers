import assert from "node:assert/strict";
import { test } from "node:test";
import {
	assertDraft,
	assertImapLiteralSize,
	assertMcpAttachmentSize,
	MAX_IMAP_LITERAL_BYTES,
	MAX_MCP_ATTACHMENT_BYTES,
	quoteImap,
	redactSmtpAuthentication,
	requireUidPlus,
	stripBccHeader,
} from "../src/mail/safety.ts";

test("permanent deletion requires UIDPLUS", () => {
	assert.throws(() => requireUidPlus(["IMAP4rev1"]), /requires IMAP UIDPLUS/);
	assert.doesNotThrow(() => requireUidPlus(["IMAP4rev1", "uidplus"]));
});

test("only drafts can be sent", () => {
	assert.throws(() => assertDraft(["\\Seen"]), /Only messages marked/);
	assert.doesNotThrow(() => assertDraft(["\\Draft"]));
});

test("IMAP quoting rejects control characters", () => {
	for (const char of ["\r", "\n", "\0", "\x7f"]) {
		assert.throws(() => quoteImap("inbox" + char), /Invalid control character/);
	}
	assert.equal(quoteImap('a"b\\c'), '"a\\"b\\\\c"');
});

test("binary payload size limits are enforced", () => {
	assert.throws(() => assertImapLiteralSize(MAX_IMAP_LITERAL_BYTES + 1), /12 MiB/);
	assert.throws(() => assertImapLiteralSize(Infinity), /12 MiB/);
	assert.throws(() => assertImapLiteralSize(-1), /12 MiB/);
	assert.doesNotThrow(() => assertImapLiteralSize(MAX_IMAP_LITERAL_BYTES));
	assert.throws(() => assertMcpAttachmentSize(MAX_MCP_ATTACHMENT_BYTES + 1), /4 MiB/);
	assert.doesNotThrow(() => assertMcpAttachmentSize(MAX_MCP_ATTACHMENT_BYTES));
});

test("BCC removal does not modify message body or folded non-BCC headers", () => {
	const source =
		"From: a@example.com\r\nBcc: hidden@example.com\r\n hidden2@example.com\r\nSubject: test\r\n\r\nBcc: body line\r\n";
	assert.equal(
		stripBccHeader(source),
		"From: a@example.com\r\nSubject: test\r\n\r\nBcc: body line\r\n",
	);
	assert.equal(
		stripBccHeader("From: a@example.com\r\nBcc: hidden@example.com\r\n\r\nbody"),
		"From: a@example.com\r\n\r\nbody",
	);
	assert.equal(stripBccHeader("Subject: test\n\nbody"), "Subject: test\n\nbody");
	assert.equal(
		stripBccHeader("Subject: folded\r\n continuation\r\n\r\nbody"),
		"Subject: folded\r\n continuation\r\n\r\nbody",
	);
	assert.throws(() => stripBccHeader("invalid message"), /Invalid MIME/);
});

test("SMTP authentication failure never exposes credential text", async () => {
	await assert.rejects(
		redactSmtpAuthentication(async () => {
			throw new Error("SMTP U0VDUkVU failed");
		}),
		(error: unknown) => error instanceof Error && error.message === "SMTP authentication failed",
	);
	assert.equal(await redactSmtpAuthentication(async () => 42), 42);
});
