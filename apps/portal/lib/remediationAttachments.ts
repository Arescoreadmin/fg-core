/**
 * remediationAttachments.ts — FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1).
 *
 * This subsystem is NOT standalone. It is a tenant-scoped component of the
 * Field Assessment Engagement Substrate.
 *
 * Pure rules for customer remediation evidence attachments, shared by the
 * panel (pre-upload checks, SHA-256, multipart body) and the portal BFF (body
 * bound). Core is the enforcement authority: it recomputes every digest,
 * re-checks every limit and the content type against the bytes.
 *
 * The content-type allowlist and limits MUST equal core
 * (services/field_assessment/remediation_attachments.py ALLOWED_CONTENT_TYPES,
 * MAX_FILES, MAX_TOTAL_BYTES); tests/security/test_portal_disclosure_parity.py
 * fails the build on drift. One entry per line for the parity parser.
 */

export const REMEDIATION_ATTACHMENT_CONTENT_TYPES: ReadonlyArray<string> = [
  'application/pdf',
  'image/png',
  'image/jpeg',
  'text/plain',
  'text/csv',
  'application/json',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
];

export const REMEDIATION_ATTACHMENT_MAX_FILES = 5;
export const REMEDIATION_ATTACHMENT_MAX_TOTAL_BYTES = 4 * 1024 * 1024;
/** Multipart framing and the evidence description on top of the file bytes. */
export const REMEDIATION_ATTACHMENT_BODY_OVERHEAD_BYTES = 256 * 1024;
export const REMEDIATION_ATTACHMENT_MAX_BODY_BYTES =
  REMEDIATION_ATTACHMENT_MAX_TOTAL_BYTES + REMEDIATION_ATTACHMENT_BODY_OVERHEAD_BYTES;

/** Browsers often report an empty type for these extensions. */
const EXTENSION_TYPES: Readonly<Record<string, string>> = {
  pdf: 'application/pdf',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  txt: 'text/plain',
  log: 'text/plain',
  csv: 'text/csv',
  json: 'application/json',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
};

export interface AttachmentCandidate {
  name: string;
  size: number;
  type: string;
}

export type AttachmentProblemCode =
  | 'ATTACHMENT_TOO_MANY'
  | 'ATTACHMENT_OVERSIZED'
  | 'ATTACHMENT_EMPTY'
  | 'ATTACHMENT_UNSUPPORTED_TYPE';

export type SelectionResult =
  | { ok: true; contentTypes: string[]; totalBytes: number }
  | { ok: false; code: AttachmentProblemCode; message: string; fileName?: string };

/** The media type core will see: the declared type, else by extension. */
export function effectiveContentType(name: string, declared: string): string {
  const media = (declared || '').split(';')[0].trim().toLowerCase();
  if (media) return media;
  const ext = (name.split('.').pop() || '').toLowerCase();
  return EXTENSION_TYPES[ext] ?? '';
}

/** Client-side pre-check of a selection (core re-validates everything). */
export function validateSelection(files: ReadonlyArray<AttachmentCandidate>): SelectionResult {
  if (files.length > REMEDIATION_ATTACHMENT_MAX_FILES) {
    return {
      ok: false,
      code: 'ATTACHMENT_TOO_MANY',
      message: `Attach at most ${REMEDIATION_ATTACHMENT_MAX_FILES} files at a time.`,
    };
  }
  let total = 0;
  const contentTypes: string[] = [];
  for (const f of files) {
    if (f.size <= 0) {
      return { ok: false, code: 'ATTACHMENT_EMPTY', message: `${f.name} is empty.`, fileName: f.name };
    }
    const ct = effectiveContentType(f.name, f.type);
    if (!REMEDIATION_ATTACHMENT_CONTENT_TYPES.includes(ct)) {
      return {
        ok: false,
        code: 'ATTACHMENT_UNSUPPORTED_TYPE',
        message: `${f.name} is not a supported file type (PDF, PNG, JPEG, text, CSV, JSON, DOCX, XLSX).`,
        fileName: f.name,
      };
    }
    total += f.size;
    if (total > REMEDIATION_ATTACHMENT_MAX_TOTAL_BYTES) {
      return {
        ok: false,
        code: 'ATTACHMENT_OVERSIZED',
        message: `Attachments are limited to ${formatBytes(REMEDIATION_ATTACHMENT_MAX_TOTAL_BYTES)} in total.`,
        fileName: f.name,
      };
    }
    contentTypes.push(ct);
  }
  return { ok: true, contentTypes, totalBytes: total };
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

/** Lower-case hex SHA-256 (Web Crypto); core compares it in constant time. */
export async function sha256Hex(data: ArrayBuffer): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export interface PreparedAttachment {
  blob: Blob;
  name: string;
  contentType: string;
  sha256: string;
}

/** The multipart body core expects: evidence JSON, files, expected digests. */
export function buildEvidenceFormData(
  evidence: Record<string, unknown>,
  attachments: ReadonlyArray<PreparedAttachment>,
): FormData {
  const form = new FormData();
  form.append('evidence', JSON.stringify(evidence));
  for (const a of attachments) {
    const typed = a.blob.type === a.contentType ? a.blob : new Blob([a.blob], { type: a.contentType });
    form.append('files', typed, a.name);
  }
  for (const a of attachments) form.append('expected_sha256', a.sha256);
  return form;
}

/** BFF bound for the only multipart route: a declared length within limit. */
export function multipartLengthAllowed(contentLength: string | null): boolean {
  if (!contentLength || !/^\d{1,12}$/.test(contentLength)) return false;
  const n = Number(contentLength);
  return n > 0 && n <= REMEDIATION_ATTACHMENT_MAX_BODY_BYTES;
}

/** The only engagement route that accepts multipart bodies through the BFF. */
export function isAttachmentUploadPath(path: ReadonlyArray<string>, method: string): boolean {
  return (
    method === 'POST' &&
    path.length === 6 &&
    path[0] === 'field-assessment' &&
    path[1] === 'engagements' &&
    path[3] === 'remediation' &&
    path[5] === 'evidence-attachments'
  );
}

/** Read bounded multipart bytes without trusting Content-Length as an allocation limit. */
export async function readBoundedMultipartBody(body: ReadableStream<Uint8Array> | null): Promise<ArrayBuffer | null> {
  if (!body) return new ArrayBuffer(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > REMEDIATION_ATTACHMENT_MAX_BODY_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return joined.buffer;
}
