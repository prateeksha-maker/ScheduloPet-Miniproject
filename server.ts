import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import express, { type Request, type Response, type NextFunction } from 'express';
import cookieParser from 'cookie-parser';
import nodemailer from 'nodemailer';
import * as XLSX from 'xlsx';
import { GoogleGenAI, Type, ThinkingLevel } from '@google/genai';
import {
  expandWeekDays,
  extractTimeRangeFromString,
  normalizeTimeHHmm,
  normalizeTimeRange,
  normalizeWeekDay,
  sanitizeCompanionPatch,
  validateEventInput,
  validateHabitInput,
  validateTimetableInput,
} from './src/utils/validation.ts';
import type {
  CalendarEvent,
  CompanionState,
  ExtractedTimetableDraft,
  Habit,
  HabitRecord,
  TimetableEntry,
  WeekDay,
} from './src/types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';
const OTP_EXPIRY_MS = 5 * 60 * 1000;
const RESEND_COOLDOWN_MS = 45 * 1000;
const MAX_OTP_ATTEMPTS = 5;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const SESSION_COOKIE_NAME = 'schedulopet_session';
const LEGACY_SESSION_COOKIE_NAME = 'pawplan_session';

// Server-side secret: use env var if provided, else cryptographically random runtime secret
const SERVER_SECRET =
  process.env.OTP_SECRET && process.env.OTP_SECRET.length >= 16
    ? process.env.OTP_SECRET
    : crypto.randomBytes(32).toString('hex');

interface OtpChallenge {
  email: string;
  otpHash: string;
  expiresAt: number;
  resendAvailableAt: number;
  attempts: number;
}

interface SessionPayload {
  uid: string;
  email: string;
  displayName: string;
  iat: number;
  exp: number;
}

interface StoredUserData {
  profile: {
    uid: string;
    email: string;
    displayName: string;
    createdAt: string;
    updatedAt: string;
  };
  timetables: TimetableEntry[];
  habits: Habit[];
  habitRecords: HabitRecord[];
  events: CalendarEvent[];
  companion?: CompanionState;
}

const otpChallenges = new Map<string, OtpChallenge>();

// Persistent server store for Email-OTP verified sessions (falls back to OS temp if project dir is read-only)
function resolveWritableDataDir(): string {
  const candidates = [
    process.env.SCHEDULO_PET_DATA_DIR,
    process.env.PAWPLAN_DATA_DIR,
    path.join(__dirname, '.data'),
    path.join(os.tmpdir(), 'schedulopet-data'),
  ].filter((d): d is string => Boolean(d && d.trim()));

  for (const dir of candidates) {
    try {
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.accessSync(dir, fs.constants.W_OK);
      return dir;
    } catch {
      // Try next writable directory
    }
  }
  return path.join(os.tmpdir(), 'schedulopet-data');
}

const DATA_DIR = resolveWritableDataDir();
const STORE_PATH = path.join(DATA_DIR, 'schedulopet-store.json');

// Preserve existing PawPlan data during the ScheduloPet rename.
const LEGACY_STORE_PATH = path.join(DATA_DIR, 'pawplan-store.json');
if (!fs.existsSync(STORE_PATH) && fs.existsSync(LEGACY_STORE_PATH)) {
  fs.copyFileSync(LEGACY_STORE_PATH, STORE_PATH);
}

function ensureStore(): Record<string, StoredUserData> {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(STORE_PATH)) {
    fs.writeFileSync(STORE_PATH, JSON.stringify({}, null, 2), 'utf8');
  }
  try {
    const raw = fs.readFileSync(STORE_PATH, 'utf8');
    return JSON.parse(raw || '{}') as Record<string, StoredUserData>;
  } catch {
    return {};
  }
}

function saveStore(store: Record<string, StoredUserData>): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const tmpPath = `${STORE_PATH}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(store, null, 2), 'utf8');
  fs.renameSync(tmpPath, STORE_PATH);
}

function deriveUidFromEmail(email: string): string {
  const hash = crypto.createHash('sha256').update(email.toLowerCase().trim()).digest('hex');
  return `otp_${hash.slice(0, 24)}`;
}

function getOrCreateUserBucket(uid: string, email: string): StoredUserData {
  const store = ensureStore();
  if (!store[uid]) {
    const now = new Date().toISOString();
    const localName = email.split('@')[0]?.replace(/[._-]+/g, ' ') || 'Student';
    const displayName = localName
      .split(' ')
      .filter(Boolean)
      .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
      .join(' ')
      .slice(0, 80) || 'Student';
    store[uid] = {
      profile: {
        uid,
        email,
        displayName,
        createdAt: now,
        updatedAt: now,
      },
      timetables: [],
      habits: [],
      habitRecords: [],
      events: [],
      companion: {
        userId: uid,
        enabled: true,
        hunger: 70,
        xp: 0,
        alertLeadMinutes: 15,
        attendedClassKeys: [],
        updatedAt: now,
      },
    };
    saveStore(store);
  }
  if (!store[uid].companion) {
    store[uid].companion = {
      userId: uid,
      enabled: true,
      hunger: 70,
      xp: 0,
      alertLeadMinutes: 15,
      attendedClassKeys: [],
      updatedAt: new Date().toISOString(),
    };
    saveStore(store);
  }
  return store[uid];
}

function hashOtp(email: string, otp: string): string {
  return crypto
    .createHmac('sha256', SERVER_SECRET)
    .update(`${email.toLowerCase().trim()}:${otp}`)
    .digest('hex');
}

function signSessionToken(payload: SessionPayload): string {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SERVER_SECRET)
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySessionToken(token: string | undefined): SessionPayload | null {
  if (!token || !token.includes('.')) return null;
  const [encoded, sig] = token.split('.');
  if (!encoded || !sig) return null;
  const expectedSig = crypto
    .createHmac('sha256', SERVER_SECRET)
    .update(encoded)
    .digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }
  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionPayload;
    if (!payload.uid || !payload.email || Date.now() > payload.exp) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

interface ResolvedSmtpConfig {
  configured: boolean;
  isGmailPreset: boolean;
  host: string;
  port: number;
  secure: boolean;
  requireTLS: boolean;
  protocolName: 'TLS' | 'STARTTLS';
  user: string;
  pass: string;
  from: string;
  rejectUnauthorized: boolean;
}

function resolveSmtpConfig(): ResolvedSmtpConfig {
  const provider = (process.env.SMTP_PROVIDER ?? '').trim().toLowerCase();
  const protocolRaw = (process.env.SMTP_PROTOCOL ?? '').trim().toLowerCase();
  const user = (process.env.SMTP_USER ?? '').trim();
  const pass = (process.env.SMTP_PASS ?? '').trim();
  let host = (process.env.SMTP_HOST ?? '').trim();
  const rawPort = Number(process.env.SMTP_PORT || 0);

  const isGmailPreset =
    provider === 'gmail' ||
    host.toLowerCase() === 'smtp.gmail.com' ||
    (!host && /@(gmail|googlemail)\.com$/i.test(user));

  if (isGmailPreset && !host) {
    host = 'smtp.gmail.com';
  }

  let port: number;
  let secure: boolean;
  let requireTLS: boolean;
  let protocolName: 'TLS' | 'STARTTLS';

  if (protocolRaw === 'tls' || protocolRaw === 'ssl') {
    port = rawPort > 0 ? rawPort : 465;
    secure = true;
    requireTLS = false;
    protocolName = 'TLS';
  } else if (protocolRaw === 'starttls') {
    port = rawPort > 0 ? rawPort : 587;
    secure = false;
    requireTLS = true;
    protocolName = 'STARTTLS';
  } else {
    port = rawPort > 0 ? rawPort : 587;
    secure = port === 465;
    requireTLS = !secure && (port === 587 || port === 25 || port === 2525);
    protocolName = secure ? 'TLS' : 'STARTTLS';
  }

  const from = (process.env.SMTP_FROM ?? '').trim() || (user ? `ScheduloPet <${user}>` : '');
  const rejectUnauthorized = process.env.SMTP_TLS_REJECT_UNAUTHORIZED !== 'false';

  return {
    configured: Boolean(host && user && pass),
    isGmailPreset,
    host,
    port,
    secure,
    requireTLS,
    protocolName,
    user,
    pass,
    from,
    rejectUnauthorized,
  };
}

function isSmtpConfigured(): boolean {
  return resolveSmtpConfig().configured;
}

function getSmtpProtocolLabel(): string | null {
  const cfg = resolveSmtpConfig();
  if (!cfg.configured) return null;
  const providerPrefix = cfg.isGmailPreset ? 'Gmail SMTP' : 'SMTP';
  return `${providerPrefix} (${cfg.protocolName} · port ${cfg.port})`;
}

function createSmtpTransporter(cfg: ResolvedSmtpConfig) {
  return nodemailer.createTransport({
    host: cfg.host,
    port: cfg.port,
    secure: cfg.secure,
    requireTLS: cfg.requireTLS,
    auth: {
      user: cfg.user,
      pass: cfg.pass,
    },
    tls: {
      minVersion: 'TLSv1.2',
      rejectUnauthorized: cfg.rejectUnauthorized,
    },
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 15000,
  });
}

function formatSmtpDeliveryError(err: unknown, cfg: ResolvedSmtpConfig): string {
  const raw = err instanceof Error ? err.message : String(err ?? '');
  const lower = raw.toLowerCase();
  if (lower.includes('535') || lower.includes('eauth') || lower.includes('invalid login') || lower.includes('not accepted')) {
    if (cfg.isGmailPreset) {
      return 'Gmail SMTP authentication failed (535). Enable 2-Step Verification on your Google account and use a 16-character Google App Password for SMTP_PASS.';
    }
    return 'SMTP authentication failed. Please verify SMTP_USER and SMTP_PASS.';
  }
  if (
    lower.includes('econnrefused') ||
    lower.includes('etimedout') ||
    lower.includes('enotfound') ||
    lower.includes('esocket') ||
    lower.includes('greeting never received')
  ) {
    return `Could not reach SMTP server (${cfg.host}:${cfg.port} via ${cfg.protocolName}). Verify SMTP_HOST, SMTP_PORT, and SMTP_PROTOCOL.`;
  }
  return 'Failed to send verification email via configured SMTP server. Check SMTP credentials and TLS/STARTTLS settings.';
}

async function sendOtpEmail(email: string, otp: string): Promise<boolean> {
  const cfg = resolveSmtpConfig();
  if (!cfg.configured) {
    return false;
  }
  const transporter = createSmtpTransporter(cfg);

  await transporter.sendMail({
    from: cfg.from,
    to: email,
    subject: 'Your ScheduloPet Verification Code',
    text: `Your ScheduloPet login verification code is: ${otp}\n\nThis code expires in 5 minutes. If you did not request this, you can safely ignore this email.`,
    html: `
      <div style="font-family: Georgia, serif; background: #F9F7F2; padding: 32px; color: #101B45;">
        <div style="max-width: 480px; margin: 0 auto; background: #FFFFFF; border-radius: 16px; padding: 28px; border: 1px solid #E2DDD3;">
          <h2 style="margin: 0 0 8px; color: #101B45;">ScheduloPet Verification Code</h2>
          <p style="margin: 0 0 20px; font-family: sans-serif; font-size: 14px; color: #4B5563;">
            Use the 6-digit code below to sign in securely to your student planner.
          </p>
          <div style="background: #F9F7F2; border: 1px solid #DDE0EF; border-radius: 12px; padding: 16px; text-align: center; font-family: monospace; font-size: 28px; font-weight: 700; letter-spacing: 8px; color: #6B2635;">
            ${escapeHtml(otp)}
          </div>
          <p style="margin: 20px 0 0; font-family: sans-serif; font-size: 12px; color: #6B7280;">
            This verification code expires in 5 minutes. Sent via ${escapeHtml(cfg.protocolName)}.
          </p>
        </div>
      </div>
    `,
  });
  return true;
}

const recentReminderEmails = new Map<string, number>();

async function sendReminderEmail(params: {
  email: string;
  kind: 'class' | 'habit' | 'event';
  title: string;
  startTime: string;
  minutesUntil: number;
  detail?: string;
}): Promise<boolean> {
  const cfg = resolveSmtpConfig();
  if (!cfg.configured) {
    return false;
  }
  const transporter = createSmtpTransporter(cfg);

  const kindLabel =
    params.kind === 'class' ? 'Class' : params.kind === 'habit' ? 'Habit' : 'Event';
  const timeText =
    params.minutesUntil <= 0
      ? 'starting now'
      : `starting in ${params.minutesUntil} minute${params.minutesUntil === 1 ? '' : 's'}`;

  await transporter.sendMail({
    from: cfg.from,
    to: params.email,
    subject: `ScheduloPet Reminder: ${params.title} (${timeText})`,
    text: `Heads up! Your ${kindLabel.toLowerCase()} "${params.title}" is ${timeText} at ${params.startTime}.${
      params.detail ? `\nDetails: ${params.detail}` : ''
    }`,
    html: `
      <div style="font-family: Georgia, serif; background: #F9F7F2; padding: 32px; color: #101B45;">
        <div style="max-width: 480px; margin: 0 auto; background: #FFFFFF; border-radius: 16px; padding: 28px; border: 1px solid #E2DDD3;">
          <p style="margin: 0 0 6px; font-family: sans-serif; font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 1px; color: #6B2635;">
            5-Minute ${escapeHtml(kindLabel)} Reminder
          </p>
          <h2 style="margin: 0 0 10px; color: #101B45;">${escapeHtml(params.title)}</h2>
          <p style="margin: 0 0 14px; font-family: sans-serif; font-size: 14px; color: #234B3D; font-weight: 600;">
            ${escapeHtml(timeText)} · ${escapeHtml(params.startTime)}
          </p>
          ${
            params.detail
              ? `<p style="margin: 0; font-family: sans-serif; font-size: 13px; color: #4B5563;">${escapeHtml(params.detail)}</p>`
              : ''
          }
        </div>
      </div>
    `,
  });
  return true;
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function excelSerialToHHmm(value: unknown): string | null {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0 && value < 1) {
    const totalMinutes = Math.round(value * 24 * 60);
    const h = Math.floor(totalMinutes / 60) % 24;
    const m = totalMinutes % 60;
    return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}`;
  }
  return normalizeTimeHHmm(String(value ?? ''));
}

function parseExcelBufferDeterministic(buffer: Buffer): {
  entries: ExtractedTimetableDraft[];
  rawPreviewText: string;
} {
  const workbook = XLSX.read(buffer, { type: 'buffer', cellDates: false });
  let firstNonEmptyCsv = '';

  for (const sheetName of workbook.SheetNames) {
    const sheet = workbook.Sheets[sheetName];
    if (!sheet) continue;
    const rows = XLSX.utils.sheet_to_json<(string | number | null)[]>(sheet, {
      header: 1,
      raw: false,
      defval: '',
      blankrows: false,
    });
    const rawCsv = XLSX.utils.sheet_to_csv(sheet);
    if (!firstNonEmptyCsv && rawCsv.trim()) {
      firstNonEmptyCsv = rawCsv;
    }
    if (rows.length < 2) continue;

    // Scan top 6 rows to locate the actual table header row
    const maxHeaderScan = Math.min(6, rows.length - 1);
    for (let headerIdx = 0; headerIdx < maxHeaderScan; headerIdx++) {
      const headerRow = rows[headerIdx].map((cell) => String(cell ?? '').trim());
      const headerLower = headerRow.map((h) => h.toLowerCase());

      // Strategy A: Row-based timetable (columns: Day, Subject, Start Time, End Time, Room)
      const dayCol = headerLower.findIndex((h) => /\b(day|weekday|days)\b/.test(h));
      const subjectCol = headerLower.findIndex((h) =>
        /\b(subject|course|class|title|module|name|paper)\b/.test(h)
      );
      const startCol = headerLower.findIndex((h) => /\b(start|from|begin)\b/.test(h));
      const endCol = headerLower.findIndex((h) => /\b(end|to|until|finish)\b/.test(h));
      const timeCol = headerLower.findIndex((h) => /\b(time|timing|timings|slot|hours|schedule)\b/.test(h));
      const roomCol = headerLower.findIndex((h) => /\b(room|location|hall|lab|venue|classroom)\b/.test(h));

      const extracted: ExtractedTimetableDraft[] = [];

      if (dayCol !== -1 && subjectCol !== -1) {
        for (let i = headerIdx + 1; i < rows.length; i++) {
          const row = rows[i];
          const days = expandWeekDays(String(row[dayCol] ?? ''));
          const subject = String(row[subjectCol] ?? '').trim();
          if (days.length === 0 || !subject) continue;

          let range: { startTime: string; endTime: string } | null = null;
          if (startCol !== -1 && endCol !== -1) {
            const s = excelSerialToHHmm(row[startCol]);
            const e = excelSerialToHHmm(row[endCol]);
            if (s && e) {
              range = normalizeTimeRange(s, e);
            }
          } else if (timeCol !== -1) {
            range = extractTimeRangeFromString(String(row[timeCol] ?? ''));
          } else {
            // Scan row for a time range cell if no explicit time header matched
            for (const cell of row) {
              const found = extractTimeRangeFromString(String(cell ?? ''));
              if (found) {
                range = found;
                break;
              }
            }
          }

          const roomNumber = roomCol !== -1 ? String(row[roomCol] ?? '').trim().slice(0, 40) : '';
          const invalidRange = !range || range.endTime <= range.startTime;

          for (const day of days) {
            extracted.push({
              tempId: crypto.randomUUID(),
              day,
              subject: subject.slice(0, 120),
              startTime: range?.startTime ?? '09:00',
              endTime: !invalidRange && range ? range.endTime : '10:00',
              roomNumber,
              warning: invalidRange ? 'Could not detect exact time; please verify.' : undefined,
            });
          }
        }
        if (extracted.length > 0) {
          return { entries: extracted, rawPreviewText: rawCsv };
        }
      }

      // Strategy B: Matrix timetable (first column has time slots, header row has weekdays)
      const dayColumns: { idx: number; days: WeekDay[] }[] = [];
      headerRow.forEach((h, idx) => {
        const days = expandWeekDays(h);
        if (days.length > 0) dayColumns.push({ idx, days });
      });

      if (dayColumns.length >= 2) {
        for (let r = headerIdx + 1; r < rows.length; r++) {
          const row = rows[r];
          const timeRange = extractTimeRangeFromString(String(row[0] ?? ''));
          if (!timeRange || timeRange.endTime <= timeRange.startTime) continue;

          for (const { idx, days } of dayColumns) {
            const cellVal = String(row[idx] ?? '').trim();
            if (!cellVal || /^(break|recess|lunch|free|-|—|none|n\/a)$/i.test(cellVal)) continue;

            const roomMatch = cellVal.match(/(?:\(|\[|room\s*|rm\s*)([A-Za-z0-9-]{2,20})(?:\)|\])?/i);
            const subject = cellVal
              .replace(/(?:\(|\[)\s*[A-Za-z0-9-]{2,20}\s*(?:\)|\])/g, '')
              .trim()
              .slice(0, 120);

            for (const day of days) {
              extracted.push({
                tempId: crypto.randomUUID(),
                day,
                subject: subject || cellVal.slice(0, 120),
                startTime: timeRange.startTime,
                endTime: timeRange.endTime,
                roomNumber: roomMatch ? roomMatch[1].slice(0, 40) : '',
              });
            }
          }
        }
        if (extracted.length > 0) {
          return { entries: extracted, rawPreviewText: rawCsv };
        }
      }
    }
  }

  return { entries: [], rawPreviewText: firstNonEmptyCsv };
}

async function extractTextFromPdfBuffer(buffer: Buffer): Promise<string> {
  const pdfjsLib = await import('pdfjs-dist/legacy/build/pdf.mjs');
  const workerPath = path.join(__dirname, 'node_modules', 'pdfjs-dist', 'legacy', 'build', 'pdf.worker.mjs');
  if (fs.existsSync(workerPath) && pdfjsLib.GlobalWorkerOptions) {
    pdfjsLib.GlobalWorkerOptions.workerSrc = pathToFileURL(workerPath).href;
  }

  const loadingTask = pdfjsLib.getDocument({
    data: new Uint8Array(buffer),
    useWorkerFetch: false,
    disableFontFace: true,
    verbosity: 0,
  });

  const pdfDoc = await loadingTask.promise;
  const pageTexts: string[] = [];

  try {
    const numPages = Math.min(pdfDoc.numPages, 15);
    for (let pageNum = 1; pageNum <= numPages; pageNum++) {
      const page = await pdfDoc.getPage(pageNum);
      const textContent = await page.getTextContent();
      const positioned: Array<{ str: string; x: number; y: number; w: number }> = [];

      for (const item of textContent.items) {
        if (!('str' in item)) continue;
        const text = item.str.trim();
        if (!text) continue;
        const transform = Array.isArray(item.transform) ? item.transform : [1, 0, 0, 1, 0, 0];
        positioned.push({
          str: text,
          x: Number(transform[4] ?? 0),
          y: Number(transform[5] ?? 0),
          w: Number(item.width ?? 0),
        });
      }

      if (positioned.length === 0) continue;

      // Sort top-to-bottom (higher y is top in PDF coords), then left-to-right
      positioned.sort((a, b) => {
        if (Math.abs(a.y - b.y) > 4) return b.y - a.y;
        return a.x - b.x;
      });

      const lines: Array<typeof positioned> = [];
      for (const token of positioned) {
        const lastLine = lines[lines.length - 1];
        if (!lastLine || Math.abs(lastLine[0].y - token.y) > 4) {
          lines.push([token]);
        } else {
          lastLine.push(token);
        }
      }

      const renderedLines = lines.map((line) => {
        line.sort((a, b) => a.x - b.x);
        let out = '';
        let prevEnd = -1;
        for (const token of line) {
          if (out) {
            const gap = token.x - prevEnd;
            out += gap > 14 ? ' | ' : ' ';
          }
          out += token.str;
          prevEnd = token.x + token.w;
        }
        return out;
      });

      pageTexts.push(renderedLines.join('\n'));
    }
  } finally {
    await pdfDoc.cleanup();
    await loadingTask.destroy();
  }

  return pageTexts.join('\n').trim();
}

function parsePdfTextDeterministic(text: string): ExtractedTimetableDraft[] {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return [];

  const extracted: ExtractedTimetableDraft[] = [];

  // Strategy 1: Try pipe-delimited or multi-column matrix/row table lines
  const gridRows = lines.map((line) => line.split(/\s*\|\s*/).map((c) => c.trim()));
  for (let headerIdx = 0; headerIdx < Math.min(8, gridRows.length - 1); headerIdx++) {
    const headerRow = gridRows[headerIdx];
    const headerLower = headerRow.map((c) => c.toLowerCase());
    const dayColumns: { idx: number; days: WeekDay[] }[] = [];
    headerRow.forEach((h, idx) => {
      const days = expandWeekDays(h);
      if (days.length > 0) dayColumns.push({ idx, days });
    });

    if (dayColumns.length >= 2) {
      for (let r = headerIdx + 1; r < gridRows.length; r++) {
        const row = gridRows[r];
        const timeRange = extractTimeRangeFromString(row[0] ?? '');
        if (!timeRange || timeRange.endTime <= timeRange.startTime) continue;

        for (const { idx, days } of dayColumns) {
          const cellVal = (row[idx] ?? '').trim();
          if (!cellVal || /^(break|recess|lunch|free|-|—|none|n\/a)$/i.test(cellVal)) continue;
          const roomMatch = cellVal.match(/(?:\(|\[|room\s*|rm\s*)([A-Za-z0-9-]{2,20})(?:\)|\])?/i);
          const subject = cellVal
            .replace(/(?:\(|\[)\s*[A-Za-z0-9-]{2,20}\s*(?:\)|\])/g, '')
            .trim()
            .slice(0, 120);
          for (const day of days) {
            extracted.push({
              tempId: crypto.randomUUID(),
              day,
              subject: subject || cellVal.slice(0, 120),
              startTime: timeRange.startTime,
              endTime: timeRange.endTime,
              roomNumber: roomMatch ? roomMatch[1].slice(0, 40) : '',
            });
          }
        }
      }
      if (extracted.length > 0) return extracted;
    }

    // Strategy 1b: Pipe-delimited row-based table (Day | Subject | Time | Room)
    const dayCol = headerLower.findIndex((h) => /\b(day|weekday|days)\b/.test(h));
    const subjectCol = headerLower.findIndex((h) => /\b(subject|course|class|title|module|name)\b/.test(h));
    if (dayCol !== -1 && subjectCol !== -1) {
      const startCol = headerLower.findIndex((h) => /\b(start|from|begin)\b/.test(h));
      const endCol = headerLower.findIndex((h) => /\b(end|to|until|finish)\b/.test(h));
      const timeCol = headerLower.findIndex((h) => /\b(time|timing|slot|hours|schedule)\b/.test(h));
      const roomCol = headerLower.findIndex((h) => /\b(room|location|hall|lab|venue)\b/.test(h));

      for (let r = headerIdx + 1; r < gridRows.length; r++) {
        const row = gridRows[r];
        const days = expandWeekDays(row[dayCol] ?? '');
        const subject = (row[subjectCol] ?? '').trim();
        if (days.length === 0 || !subject) continue;

        let range: { startTime: string; endTime: string } | null = null;
        if (startCol !== -1 && endCol !== -1) {
          range = normalizeTimeRange(row[startCol] ?? '', row[endCol] ?? '');
        } else if (timeCol !== -1) {
          range = extractTimeRangeFromString(row[timeCol] ?? '');
        } else {
          range = extractTimeRangeFromString(row.join(' '));
        }

        const roomNumber = roomCol !== -1 ? (row[roomCol] ?? '').trim().slice(0, 40) : '';
        const invalidRange = !range || range.endTime <= range.startTime;
        for (const day of days) {
          extracted.push({
            tempId: crypto.randomUUID(),
            day,
            subject: subject.slice(0, 120),
            startTime: range?.startTime ?? '09:00',
            endTime: !invalidRange && range ? range.endTime : '10:00',
            roomNumber,
            warning: invalidRange ? 'Could not detect exact time; please verify.' : undefined,
          });
        }
      }
      if (extracted.length > 0) return extracted;
    }
  }

  // Strategy 2: Line-by-line or sticky-day schedule parsing
  let currentDay: WeekDay | null = null;
  for (const line of lines) {
    const cleanLine = line.replace(/\s*\|\s*/g, ' ').replace(/\s+/g, ' ').trim();
    if (/^(day|weekday|subject|course|time|timetable|schedule|semester)\b/i.test(cleanLine) && !extractTimeRangeFromString(cleanLine)) {
      continue;
    }

    // Check if the line begins with or is purely a day token
    const soloDays = expandWeekDays(cleanLine);
    if (soloDays.length === 1 && cleanLine.length <= 12) {
      currentDay = soloDays[0];
      continue;
    }

    const dayMatch = cleanLine.match(
      /\b(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Mon|Tue|Tues|Wed|Thu|Thur|Thurs|Fri|Sat|MWF|TTh)\b/i
    );
    const detectedDays: WeekDay[] = dayMatch
      ? expandWeekDays(dayMatch[1])
      : currentDay
      ? [currentDay]
      : [];
    const timeRange = extractTimeRangeFromString(cleanLine);

    if (detectedDays.length > 0 && timeRange) {
      if (dayMatch && detectedDays.length === 1) {
        currentDay = detectedDays[0];
      }

      const roomMatch = cleanLine.match(
        /(?:\(|\[)?\b(?:Room|Rm|Hall|Lab|Venue)\b\s*[:#-]?\s*([A-Za-z0-9-]{2,20})(?:\)|\])?|\b([A-Z]{1,4}-\d{2,4}[A-Z]?)\b/i
      );
      const roomNumber = (roomMatch?.[1] || roomMatch?.[2] || '').trim().slice(0, 40);

      let subject = cleanLine;
      if (dayMatch) {
        subject = subject.replace(new RegExp(`\\b${dayMatch[1]}\\b`, 'i'), '');
      }
      subject = subject
        .replace(
          /(\d{1,2}(?:[:.h]\d{2})?(?:\s*[ap]\.?m\.?)?|\b(?:[01]\d|2[0-3])[0-5]\d)\s*(?:-|–|—|\bto\b)\s*(\d{1,2}(?:[:.h]\d{2})?(?:\s*[ap]\.?m\.?)?|\b(?:[01]\d|2[0-3])[0-5]\d)/i,
          ''
        )
        .replace(/(?:\(|\[)?\b(?:Room|Rm|Hall|Lab|Venue)\b\s*[:#-]?\s*[A-Za-z0-9-]{2,20}(?:\)|\])?/gi, '')
        .replace(roomNumber ? new RegExp(`\\b${roomNumber.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'g') : /$^/, '')
        .replace(/^[\s|,:;-]+|[\s|,:;-]+$/g, '')
        .replace(/\s+/g, ' ')
        .trim();

      if (subject.length >= 2) {
        const invalidRange = timeRange.endTime <= timeRange.startTime;
        for (const day of detectedDays) {
          extracted.push({
            tempId: crypto.randomUUID(),
            day,
            subject: subject.slice(0, 120),
            startTime: timeRange.startTime,
            endTime: !invalidRange ? timeRange.endTime : '10:00',
            roomNumber,
            warning: invalidRange ? 'Verify extracted class timing before saving.' : undefined,
          });
        }
      }
    }
  }

  return extracted;
}

function inferPhotoMimeType(fileName: string, mimeType: string): string | null {
  const lowerMime = mimeType.trim().toLowerCase();
  if (lowerMime.startsWith('image/')) {
    return lowerMime === 'image/jpg' ? 'image/jpeg' : lowerMime;
  }
  const ext = path.extname(fileName).toLowerCase();
  switch (ext) {
    case '.jpg':
    case '.jpeg':
      return 'image/jpeg';
    case '.png':
      return 'image/png';
    case '.webp':
      return 'image/webp';
    case '.gif':
      return 'image/gif';
    case '.heic':
      return 'image/heic';
    case '.heif':
      return 'image/heif';
    default:
      return null;
  }
}

async function extractWithGemini(params: {
  mode: 'photo' | 'pdf' | 'pdf-text' | 'excel-fallback';
  mimeType?: string;
  base64Data?: string;
  textContent?: string;
}): Promise<{ entries: ExtractedTimetableDraft[]; notes: string }> {
  const ai = getGeminiClient();
  if (!ai) {
    throw new Error(
      'GEMINI_API_KEY is not configured in the server environment. Configure GEMINI_API_KEY in Settings > Secrets to enable Photo OCR and scanned PDF extraction.'
    );
  }

  const prompt =
    params.mode === 'photo'
      ? 'Extract every class, lecture, lab, or study session from this student timetable image. Normalize days to Monday, Tuesday, Wednesday, Thursday, Friday, or Saturday (expand multi-day codes like MWF into separate entries). Normalize all times to 24-hour HH:mm format (e.g., 09:00, 14:30). If a room number or hall is shown, include it; otherwise use an empty string. Do not invent classes that are not visible in the image. If any entry has unclear text or timing, add a brief warning string.'
      : params.mode === 'pdf'
      ? 'Extract every class, lecture, lab, or study session from this student timetable PDF document. Normalize days to Monday, Tuesday, Wednesday, Thursday, Friday, or Saturday (expand multi-day codes like MWF into separate entries). Normalize all times to 24-hour HH:mm format (e.g., 09:00, 14:30). If a room number or hall is shown, include it; otherwise use an empty string. Do not invent classes not present in the document.'
      : params.mode === 'pdf-text'
      ? `Extract every class, lecture, lab, or study session from this extracted PDF timetable text. Normalize days to Monday, Tuesday, Wednesday, Thursday, Friday, or Saturday and times to 24-hour HH:mm format:\n\n${params.textContent ?? ''}`
      : `Extract every class or study session from this CSV/spreadsheet timetable text into structured entries:\n\n${params.textContent ?? ''}`;

  const contents =
    params.mode === 'excel-fallback' || params.mode === 'pdf-text'
      ? prompt
      : {
          parts: [
            {
              inlineData: {
                mimeType: params.mimeType || 'image/png',
                data: params.base64Data || '',
              },
            },
            { text: prompt },
          ],
        };

  const response = await ai.models.generateContent({
    model: 'gemini-4-hydrogen',
    contents,
    config: {
      systemInstruction:
        'You are an accurate academic timetable parser. Only extract real timetable rows visible in the input. Never fabricate entries.',
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          notes: {
            type: Type.STRING,
            description: 'Brief note about extraction quality or any unreadable sections.',
          },
          entries: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                day: {
                  type: Type.STRING,
                  description: 'Monday, Tuesday, Wednesday, Thursday, Friday, or Saturday',
                },
                subject: {
                  type: Type.STRING,
                  description: 'Subject or course name',
                },
                startTime: {
                  type: Type.STRING,
                  description: 'Start time in 24h HH:mm format',
                },
                endTime: {
                  type: Type.STRING,
                  description: 'End time in 24h HH:mm format',
                },
                roomNumber: {
                  type: Type.STRING,
                  description: 'Room number or empty string',
                },
                warning: {
                  type: Type.STRING,
                  description: 'Optional warning if text or time was ambiguous',
                },
              },
              required: ['day', 'subject', 'startTime', 'endTime', 'roomNumber'],
            },
          },
        },
        required: ['entries'],
      },
    },
  });

  const rawText = (response.text ?? '{"entries":[]}')
    .trim()
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();

  const parsed = JSON.parse(rawText || '{"entries":[]}') as {
    notes?: string;
    entries?: Array<{
      day: string;
      subject: string;
      startTime: string;
      endTime: string;
      roomNumber?: string;
      warning?: string;
    }>;
  };

  const entries: ExtractedTimetableDraft[] = [];
  for (const item of parsed.entries ?? []) {
    const days = expandWeekDays(item.day || '');
    const subject = (item.subject || '').trim().slice(0, 120);
    if (days.length === 0 || !subject) continue;

    let range = normalizeTimeRange(item.startTime || '', item.endTime || '');
    if (!range) {
      range = extractTimeRangeFromString(`${item.startTime || ''} - ${item.endTime || ''}`);
    }
    const invalidRange = !range || range.endTime <= range.startTime;

    for (const day of days) {
      entries.push({
        tempId: crypto.randomUUID(),
        day,
        subject,
        startTime: range?.startTime ?? '09:00',
        endTime: !invalidRange && range ? range.endTime : '10:00',
        roomNumber: (item.roomNumber ?? '').trim().slice(0, 40),
        warning:
          item.warning ||
          (invalidRange ? 'Verify extracted class timing before saving.' : undefined),
      });
    }
  }

  return { entries, notes: parsed.notes ?? '' };
}

interface AuthedRequest extends Request {
  sessionUser?: SessionPayload;
}

function requireOtpSession(req: AuthedRequest, res: Response, next: NextFunction): void {
  const cookieToken = (req.cookies?.[SESSION_COOKIE_NAME] || req.cookies?.[LEGACY_SESSION_COOKIE_NAME]) as string | undefined;
  const authHeader = req.headers.authorization;
  const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;

  const tokenToVerify = bearerToken || cookieToken;
  const payload = verifySessionToken(tokenToVerify);
  if (!payload) {
    res.status(401).json({ error: 'Authentication required. Please log in to continue.' });
    return;
  }

  // CSRF check for mutating requests authenticated solely via cookie
  if (!bearerToken && !['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    const requestedWith = req.headers['x-requested-with'];
    const originHeader = req.headers.origin;
    const hostHeader = req.get('host');
    let sameOrigin = requestedWith === 'ScheduloPet';
    if (!sameOrigin && originHeader && hostHeader) {
      try {
        sameOrigin = new URL(originHeader).host === hostHeader;
      } catch {
        sameOrigin = false;
      }
    }
    if (!sameOrigin) {
      res.status(403).json({ error: 'Cross-site request rejected.' });
      return;
    }
  }

  req.sessionUser = payload;
  next();
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '25mb' }));
  app.use(cookieParser());

  // --- Auth Endpoints ---
  app.post('/api/auth/send-otp', async (req: Request, res: Response) => {
    try {
      const rawEmail = String(req.body?.email ?? '').trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail) || rawEmail.length > 254) {
        res.status(400).json({ error: 'Please enter a valid email address.' });
        return;
      }

      const existing = otpChallenges.get(rawEmail);
      const now = Date.now();
      if (existing && now < existing.resendAvailableAt) {
        const waitSeconds = Math.ceil((existing.resendAvailableAt - now) / 1000);
        res.status(429).json({
          error: `Please wait ${waitSeconds}s before requesting another verification code.`,
          retryAfterSeconds: waitSeconds,
        });
        return;
      }

      const otp = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
      const challenge: OtpChallenge = {
        email: rawEmail,
        otpHash: hashOtp(rawEmail, otp),
        expiresAt: now + OTP_EXPIRY_MS,
        resendAvailableAt: now + RESEND_COOLDOWN_MS,
        attempts: 0,
      };
      otpChallenges.set(rawEmail, challenge);

      const smtpCfg = resolveSmtpConfig();
      let emailSent = false;
      try {
        emailSent = await sendOtpEmail(rawEmail, otp);
      } catch (mailError) {
        console.error('SMTP delivery error:', mailError);
        res.status(502).json({
          error: formatSmtpDeliveryError(mailError, smtpCfg),
        });
        return;
      }

      res.json({
        ok: true,
        email: rawEmail,
        expiresInSeconds: OTP_EXPIRY_MS / 1000,
        resendCooldownSeconds: RESEND_COOLDOWN_MS / 1000,
        smtpConfigured: emailSent,
        smtpProtocol: emailSent ? getSmtpProtocolLabel() : null,
        // Only surface a one-time preview code when SMTP is not configured in environment
        ...(emailSent ? {} : { devPreviewOtp: otp }),
      });
    } catch (err) {
      console.error('send-otp error:', err);
      res.status(500).json({ error: 'Unable to generate verification code.' });
    }
  });

  app.post('/api/auth/verify-otp', (req: Request, res: Response) => {
    const rawEmail = String(req.body?.email ?? '').trim().toLowerCase();
    const otp = String(req.body?.otp ?? '').trim();

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail)) {
      res.status(400).json({ error: 'Invalid email address.' });
      return;
    }
    if (!/^\d{6}$/.test(otp)) {
      res.status(400).json({ error: 'Please enter the complete 6-digit OTP code.' });
      return;
    }

    const challenge = otpChallenges.get(rawEmail);
    if (!challenge) {
      res.status(400).json({ error: 'No active verification code found. Please request a new OTP.' });
      return;
    }

    if (Date.now() > challenge.expiresAt) {
      otpChallenges.delete(rawEmail);
      res.status(400).json({ error: 'This OTP has expired. Please request a new code.' });
      return;
    }

    if (challenge.attempts >= MAX_OTP_ATTEMPTS) {
      otpChallenges.delete(rawEmail);
      res.status(429).json({ error: 'Too many incorrect attempts. Please request a new OTP.' });
      return;
    }

    challenge.attempts += 1;
    const candidateHash = hashOtp(rawEmail, otp);
    const a = Buffer.from(candidateHash, 'hex');
    const b = Buffer.from(challenge.otpHash, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      const remaining = MAX_OTP_ATTEMPTS - challenge.attempts;
      res.status(401).json({
        error:
          remaining > 0
            ? `Incorrect OTP code. ${remaining} attempt${remaining === 1 ? '' : 's'} remaining.`
            : 'Too many incorrect attempts. Please request a new OTP.',
      });
      return;
    }

    otpChallenges.delete(rawEmail);
    const uid = deriveUidFromEmail(rawEmail);
    const bucket = getOrCreateUserBucket(uid, rawEmail);

    const sessionPayload: SessionPayload = {
      uid,
      email: rawEmail,
      displayName: bucket.profile.displayName,
      iat: Date.now(),
      exp: Date.now() + SESSION_TTL_MS,
    };
    const token = signSessionToken(sessionPayload);
    const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';

    res.cookie(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      secure: isHttps,
      sameSite: isHttps ? 'none' : 'lax',
      ...(isHttps ? { partitioned: true } : {}),
      maxAge: SESSION_TTL_MS,
      path: '/',
    });

    res.json({
      ok: true,
      token,
      smtpConfigured: isSmtpConfigured(),
      smtpProtocol: getSmtpProtocolLabel(),
      user: {
        uid,
        email: rawEmail,
        displayName: bucket.profile.displayName,
        authProvider: 'email-otp',
        emailVerified: true,
        createdAt: bucket.profile.createdAt,
      },
    });
  });

  app.get('/api/auth/session', (req: Request, res: Response) => {
    const cookieToken = (req.cookies?.[SESSION_COOKIE_NAME] || req.cookies?.[LEGACY_SESSION_COOKIE_NAME]) as string | undefined;
    const authHeader = req.headers.authorization;
    const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
    const activeToken = bearerToken || cookieToken;
    const payload = verifySessionToken(activeToken);
    if (!payload) {
      res.json({
        authenticated: false,
        smtpConfigured: isSmtpConfigured(),
        smtpProtocol: getSmtpProtocolLabel(),
      });
      return;
    }
    const bucket = getOrCreateUserBucket(payload.uid, payload.email);
    res.json({
      authenticated: true,
      token: activeToken,
      smtpConfigured: isSmtpConfigured(),
      smtpProtocol: getSmtpProtocolLabel(),
      user: {
        uid: payload.uid,
        email: payload.email,
        displayName: bucket.profile.displayName,
        authProvider: 'email-otp',
        emailVerified: true,
        createdAt: bucket.profile.createdAt,
      },
    });
  });

  app.post('/api/auth/logout', (req: Request, res: Response) => {
    const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
    const cookieOptions = {
      httpOnly: true,
      secure: isHttps,
      sameSite: isHttps ? 'none' : 'lax',
      ...(isHttps ? { partitioned: true } : {}),
      path: '/',
    } as const;
    res.clearCookie(SESSION_COOKIE_NAME, cookieOptions);
    res.clearCookie(LEGACY_SESSION_COOKIE_NAME, cookieOptions);
    res.json({ ok: true });
  });

  // --- 5-Minute Pre-Start Email Reminder ---
  app.post('/api/reminders/send-email', async (req: Request, res: Response) => {
    try {
      const cookieToken = (req.cookies?.[SESSION_COOKIE_NAME] || req.cookies?.[LEGACY_SESSION_COOKIE_NAME]) as string | undefined;
      const authHeader = req.headers.authorization;
      const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
      const sessionUser = verifySessionToken(bearerToken || cookieToken);
      const targetEmail = (sessionUser?.email || String(req.body?.email ?? '')).trim().toLowerCase();

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(targetEmail)) {
        res.status(400).json({ error: 'Valid recipient email is required.' });
        return;
      }

      const kind = req.body?.kind;
      if (kind !== 'class' && kind !== 'habit' && kind !== 'event') {
        res.status(400).json({ error: 'Invalid reminder kind.' });
        return;
      }

      const title = String(req.body?.title ?? '').trim().slice(0, 120);
      const startTime = String(req.body?.startTime ?? '').trim().slice(0, 20);
      const minutesUntil = Number(req.body?.minutesUntil ?? 5);
      const detail = String(req.body?.detail ?? '').trim().slice(0, 240);
      const dedupeKey = String(req.body?.dedupeKey ?? `${targetEmail}:${kind}:${title}:${startTime}`);

      if (!title || !startTime) {
        res.status(400).json({ error: 'Reminder title and startTime are required.' });
        return;
      }

      const lastSent = recentReminderEmails.get(dedupeKey);
      if (lastSent && Date.now() - lastSent < 10 * 60 * 1000) {
        res.json({ ok: true, emailSent: false, deduplicated: true });
        return;
      }

      if (!isSmtpConfigured()) {
        res.json({ ok: true, emailSent: false, smtpConfigured: false });
        return;
      }

      await sendReminderEmail({
        email: targetEmail,
        kind,
        title,
        startTime,
        minutesUntil,
        detail,
      });
      recentReminderEmails.set(dedupeKey, Date.now());
      res.json({ ok: true, emailSent: true, smtpConfigured: true });
    } catch (err) {
      console.error('Reminder email error:', err);
      res.status(500).json({ error: 'Unable to send reminder email.' });
    }
  });

  // --- Timetable Extraction API (Excel/CSV, Photo OCR, PDF) ---
  app.post('/api/timetable/extract', async (req: Request, res: Response) => {
    try {
      const mode = req.body?.mode as 'excel' | 'photo' | 'pdf' | undefined;
      const fileName = String(req.body?.fileName ?? '');
      const mimeType = String(req.body?.mimeType ?? '');
      const base64Data = String(req.body?.base64Data ?? '');

      if (!mode || !base64Data) {
        res.status(400).json({ error: 'Missing uploaded file data or extraction mode.' });
        return;
      }

      const cleanBase64 = base64Data.includes(',') ? base64Data.split(',')[1] : base64Data;
      const buffer = Buffer.from(cleanBase64, 'base64');

      if (buffer.length === 0 || buffer.length > 15 * 1024 * 1024) {
        res.status(400).json({ error: 'File must be non-empty and under 15 MB.' });
        return;
      }

      if (mode === 'excel') {
        const ext = path.extname(fileName).toLowerCase();
        if (ext && !['.xlsx', '.xls', '.csv'].includes(ext)) {
          res.status(400).json({ error: 'Please upload a valid .xlsx, .xls, or .csv spreadsheet.' });
          return;
        }
        const { entries, rawPreviewText } = parseExcelBufferDeterministic(buffer);
        if (entries.length > 0) {
          res.json({
            entries,
            notes: `Extracted ${entries.length} classes from ${fileName || 'spreadsheet'}. Please review before saving.`,
          });
          return;
        }

        // Fallback to Gemini structured parsing if spreadsheet uses non-standard headers
        if (rawPreviewText.trim().length > 0 && getGeminiClient()) {
          const aiResult = await extractWithGemini({
            mode: 'excel-fallback',
            textContent: rawPreviewText.slice(0, 12000),
          });
          res.json(aiResult);
          return;
        }

        res.status(422).json({
          error:
            'Could not recognize timetable columns or grid layout in this spreadsheet. Ensure it includes Day, Subject, and Start/End times.',
        });
        return;
      }

      if (mode === 'photo') {
        const resolvedMime = inferPhotoMimeType(fileName, mimeType);
        if (!resolvedMime) {
          res.status(400).json({ error: 'Photo upload supports JPG, JPEG, PNG, or WEBP images.' });
          return;
        }
        if (!getGeminiClient()) {
          res.status(503).json({
            error:
              'Photo OCR requires GEMINI_API_KEY in server Secrets. Configure GEMINI_API_KEY or upload an Excel/CSV or text-based PDF timetable.',
          });
          return;
        }
        const aiResult = await extractWithGemini({
          mode: 'photo',
          mimeType: resolvedMime,
          base64Data: cleanBase64,
        });
        if (aiResult.entries.length === 0) {
          res.status(422).json({
            error: 'No readable timetable classes were detected in this image. Try a clearer, well-lit photo.',
          });
          return;
        }
        res.json({
          entries: aiResult.entries,
          notes:
            aiResult.notes ||
            `Extracted ${aiResult.entries.length} classes via Photo OCR. Please review before saving.`,
        });
        return;
      }

      if (mode === 'pdf') {
        const isPdf =
          mimeType.toLowerCase().includes('pdf') ||
          fileName.toLowerCase().endsWith('.pdf') ||
          buffer.subarray(0, 5).toString('ascii') === '%PDF-';
        if (!isPdf) {
          res.status(400).json({ error: 'Please upload a valid PDF document.' });
          return;
        }

        let pdfText = '';
        try {
          pdfText = await extractTextFromPdfBuffer(buffer);
        } catch (pdfErr) {
          console.warn('PDF text pre-extraction warning:', pdfErr);
        }

        const hasGemini = Boolean(getGeminiClient());
        let aiNotes = '';

        if (hasGemini) {
          // 1. Try direct multimodal PDF parsing for scanned tables & formatted grids (< 10 MB)
          if (buffer.length <= 10 * 1024 * 1024) {
            try {
              const aiResult = await extractWithGemini({
                mode: 'pdf',
                mimeType: 'application/pdf',
                base64Data: cleanBase64,
              });
              if (aiResult.entries.length > 0) {
                res.json({
                  entries: aiResult.entries,
                  notes:
                    aiResult.notes ||
                    `Extracted ${aiResult.entries.length} classes from PDF. Please review before saving.`,
                });
                return;
              }
              aiNotes = aiResult.notes;
            } catch (geminiPdfErr) {
              console.warn('Gemini direct PDF extraction fell back to text parser:', geminiPdfErr);
            }
          }

          // 2. Fallback to extracted PDF text with Gemini
          if (pdfText.trim().length > 0) {
            try {
              const textAiResult = await extractWithGemini({
                mode: 'pdf-text',
                textContent: pdfText.slice(0, 16000),
              });
              if (textAiResult.entries.length > 0) {
                res.json({
                  entries: textAiResult.entries,
                  notes:
                    textAiResult.notes ||
                    `Extracted ${textAiResult.entries.length} classes from PDF text. Please review before saving.`,
                });
                return;
              }
            } catch (geminiTextErr) {
              console.warn('Gemini PDF-text extraction fell back to deterministic parser:', geminiTextErr);
            }
          }
        }

        // 3. Deterministic PDF parser fallback (works without GEMINI_API_KEY on text PDFs)
        if (pdfText.trim().length > 0) {
          const deterministicEntries = parsePdfTextDeterministic(pdfText);
          if (deterministicEntries.length > 0) {
            res.json({
              entries: deterministicEntries,
              notes: `Extracted ${deterministicEntries.length} classes from PDF text. Please review days and times before saving.`,
            });
            return;
          }
        }

        if (!hasGemini && pdfText.trim().length === 0) {
          res.status(422).json({
            error:
              'This PDF appears to be a scanned image with no selectable text. Configure GEMINI_API_KEY in Settings > Secrets for scanned PDF OCR, or upload an Excel/CSV file.',
          });
          return;
        }

        res.status(422).json({
          error:
            aiNotes ||
            'No timetable entries could be extracted from this PDF. Verify the document contains a readable schedule table.',
        });
        return;
      }

      res.status(400).json({ error: 'Unsupported extraction mode.' });
    } catch (err) {
      console.error('Timetable extraction error:', err);
      const message = err instanceof Error ? err.message : 'Failed to extract timetable data.';
      res.status(500).json({ error: message });
    }
  });

  // --- Server-Side User-Isolated Planner CRUD (for Email-OTP authenticated sessions) ---
  app.get('/api/planner/data', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    res.json(bucket);
  });

  app.put('/api/planner/profile', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const displayName = String(req.body?.displayName ?? '').trim().slice(0, 80);
    if (!displayName) {
      res.status(400).json({ error: 'Display name cannot be empty.' });
      return;
    }
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    bucket.profile.displayName = displayName;
    bucket.profile.updatedAt = new Date().toISOString();
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ profile: bucket.profile });
  });

  app.post('/api/planner/timetables/batch', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const items = Array.isArray(req.body?.entries) ? req.body.entries : [];
    const replaceExisting = Boolean(req.body?.replaceExisting);
    const validated: TimetableEntry[] = [];
    const now = new Date().toISOString();

    for (const raw of items) {
      const check = validateTimetableInput(raw);
      if (!check.valid) {
        res.status(400).json({ error: check.error });
        return;
      }
      validated.push({
        id: crypto.randomUUID(),
        userId: user.uid,
        ...check.data,
        createdAt: now,
        updatedAt: now,
      });
    }

    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    bucket.timetables = replaceExisting ? validated : [...bucket.timetables, ...validated];
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ timetables: bucket.timetables });
  });

  app.post('/api/planner/timetables', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const check = validateTimetableInput(req.body ?? {});
    if (!check.valid) {
      res.status(400).json({ error: check.error });
      return;
    }
    const now = new Date().toISOString();
    const entry: TimetableEntry = {
      id: crypto.randomUUID(),
      userId: user.uid,
      ...check.data,
      createdAt: now,
      updatedAt: now,
    };
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    bucket.timetables.push(entry);
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ entry });
  });

  app.put('/api/planner/timetables/:id', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const check = validateTimetableInput(req.body ?? {});
    if (!check.valid) {
      res.status(400).json({ error: check.error });
      return;
    }
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    const idx = bucket.timetables.findIndex((t) => t.id === req.params.id && t.userId === user.uid);
    if (idx === -1) {
      res.status(404).json({ error: 'Timetable entry not found.' });
      return;
    }
    bucket.timetables[idx] = {
      ...bucket.timetables[idx],
      ...check.data,
      updatedAt: new Date().toISOString(),
    };
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ entry: bucket.timetables[idx] });
  });

  app.delete('/api/planner/timetables/:id', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    bucket.timetables = bucket.timetables.filter((t) => t.id !== req.params.id);
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ ok: true });
  });

  app.post('/api/planner/habits', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const check = validateHabitInput(req.body ?? {});
    if (!check.valid) {
      res.status(400).json({ error: check.error });
      return;
    }
    const now = new Date().toISOString();
    const habit: Habit = {
      id: crypto.randomUUID(),
      userId: user.uid,
      ...check.data,
      createdAt: now,
      updatedAt: now,
    };
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    bucket.habits.push(habit);
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ habit });
  });

  app.put('/api/planner/habits/:id', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const check = validateHabitInput(req.body ?? {});
    if (!check.valid) {
      res.status(400).json({ error: check.error });
      return;
    }
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    const idx = bucket.habits.findIndex((h) => h.id === req.params.id && h.userId === user.uid);
    if (idx === -1) {
      res.status(404).json({ error: 'Habit not found.' });
      return;
    }
    bucket.habits[idx] = {
      ...bucket.habits[idx],
      ...check.data,
      updatedAt: new Date().toISOString(),
    };
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ habit: bucket.habits[idx] });
  });

  app.delete('/api/planner/habits/:id', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    bucket.habits = bucket.habits.filter((h) => h.id !== req.params.id);
    bucket.habitRecords = bucket.habitRecords.filter((r) => r.habitId !== req.params.id);
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ ok: true });
  });

  app.put('/api/planner/habit-records', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const habitId = String(req.body?.habitId ?? '').trim();
    const date = String(req.body?.date ?? '').trim();
    const completed = Boolean(req.body?.completed);

    if (!habitId || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      res.status(400).json({ error: 'Invalid habitId or date.' });
      return;
    }

    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    const ownsHabit = bucket.habits.some((h) => h.id === habitId);
    if (!ownsHabit) {
      res.status(404).json({ error: 'Referenced habit not found.' });
      return;
    }

    const recordId = `${user.uid}_${habitId}_${date}`;
    const now = new Date().toISOString();
    const existingIdx = bucket.habitRecords.findIndex((r) => r.id === recordId);
    const record: HabitRecord = {
      id: recordId,
      habitId,
      userId: user.uid,
      date,
      completed,
      updatedAt: now,
    };

    if (existingIdx >= 0) {
      bucket.habitRecords[existingIdx] = record;
    } else {
      bucket.habitRecords.push(record);
    }
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ record });
  });

  app.post('/api/planner/events', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const check = validateEventInput(req.body ?? {});
    if (!check.valid) {
      res.status(400).json({ error: check.error });
      return;
    }
    const now = new Date().toISOString();
    const event: CalendarEvent = {
      id: crypto.randomUUID(),
      userId: user.uid,
      ...check.data,
      createdAt: now,
      updatedAt: now,
    };
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    bucket.events.push(event);
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ event });
  });

  app.put('/api/planner/events/:id', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const check = validateEventInput(req.body ?? {});
    if (!check.valid) {
      res.status(400).json({ error: check.error });
      return;
    }
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    const idx = bucket.events.findIndex((e) => e.id === req.params.id && e.userId === user.uid);
    if (idx === -1) {
      res.status(404).json({ error: 'Event not found.' });
      return;
    }
    bucket.events[idx] = {
      ...bucket.events[idx],
      ...check.data,
      updatedAt: new Date().toISOString(),
    };
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ event: bucket.events[idx] });
  });

  app.delete('/api/planner/events/:id', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    bucket.events = bucket.events.filter((e) => e.id !== req.params.id);
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ ok: true });
  });

  app.put('/api/planner/companion', requireOtpSession, (req: AuthedRequest, res: Response) => {
    const user = req.sessionUser!;
    const patch = sanitizeCompanionPatch(req.body ?? {});
    const store = ensureStore();
    const bucket = getOrCreateUserBucket(user.uid, user.email);
    const updated: CompanionState = {
      ...bucket.companion!,
      ...patch,
      userId: user.uid,
      updatedAt: new Date().toISOString(),
    };
    bucket.companion = updated;
    store[user.uid] = bucket;
    saveStore(store);
    res.json({ companion: updated });
  });

  // Vite middleware in development, static assets in production
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ScheduloPet server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start ScheduloPet server:', err);
  process.exit(1);
});
