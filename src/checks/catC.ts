import crypto from 'node:crypto';
import type { AuditContext } from '../auditContext';
import type { CheckModule, ModuleResult } from '../registry';
import type { EvidenceItem } from '../types';
import { bodyText, evidenceFromResult, header, safeExcerpt } from './helpers';
import { tryRequest } from './shared';

function res(status: ModuleResult['status'], detail: string, evidence: EvidenceItem[], notes?: string[], reason?: string): ModuleResult {
  return { status, detail, evidence, ...(notes && notes.length > 0 ? { notes } : {}), ...(reason ? { reason } : {}) };
}

const LOCKOUT_RE = /lock(?:ed)?\s*out|too many (?:attempts|requests|logins)|account (?:is )?locked|captcha|temporarily blocked/i;

function c1Prereq(ctx: AuditContext): boolean {
  return Boolean(ctx.allowed && ctx.account && ctx.job.scope.loginEndpoint && ctx.job.scope.allowLoginBurst);
}

function c1Detail(ctx: AuditContext): string | undefined {
  if (!ctx.account) return undefined;
  if (!ctx.job.scope.loginEndpoint) return 'login endpoint is not declared in SCOPE';
  if (!ctx.job.scope.allowLoginBurst) return 'explicit login-burst approval is OFF';
  return undefined;
}

const C1: CheckModule = {
  id: 'C1',
  prasyarat: c1Prereq,
  prasyaratDetail: c1Detail,
  async run(ctx) {
    const loginPath = ctx.job.scope.loginEndpoint;
    const maxAttempts = 30;
    const evidence: EvidenceItem[] = [];
    const observations: string[] = [];
    let attempts = 0;
    let consecutive5xx = 0;
    let limitedAt: number | undefined;
    let stoppedBy5xx = false;
    let lastItem: EvidenceItem | undefined;
    const probeUsername = 'pentest-probe@example.invalid';
    const probePassword = 'WrongProbePass!1';
    const account = ctx.account;
    if (!account) return res('TIDAK BISA DIUJI', 'A declared test account is required for C1', [], undefined, 'Butuh satu akun uji');
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      const probe = await tryRequest(ctx, {
        path: loginPath,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: account.username, password: probePassword }),
        follow: false,
        label: `login rate-limit attempt ${attempt}`,
        loginAttempt: 'C1',
        checkId: 'C1',
      });
      if (!probe.ok) {
        return res('TIDAK BISA DIUJI', `Login burst stopped by request error after ${attempt - 1} attempt(s): ${probe.error}`, evidence.concat(lastItem ? [lastItem] : []), observations, 'Probe request failed');
      }
      attempts = attempt;
      const status = probe.result.response.status;
      const retryAfter = header(probe.result, 'retry-after');
      const text = bodyText(probe.result.response);
      const lockout = LOCKOUT_RE.test(text);
      const limited = status === 429 || retryAfter !== undefined || lockout;
      observations.push(`attempt ${attempt}: status=${status}${retryAfter !== undefined ? ` retry-after=${retryAfter}` : ''} lockout=${lockout}`);
      const item = evidenceFromResult(`Login attempt ${attempt}`, probe.result, {
        note: `status=${status}; retry-after=${retryAfter ?? 'absent'}; lockout-message=${lockout}`,
      });
      // Keep evidence compact: first attempt plus the stopping attempt.
      if (attempt === 1) evidence.push(item);
      lastItem = item;
      if (limited) {
        limitedAt = attempt;
        break;
      }
      if (status >= 500) {
        consecutive5xx += 1;
        if (consecutive5xx >= 2) {
          stoppedBy5xx = true;
          break;
        }
      } else {
        consecutive5xx = 0;
      }
    }
    if (lastItem && !evidence.includes(lastItem)) evidence.push(lastItem);
    if (limitedAt !== undefined) {
      return res('BERSIH', `Login rate limiting observed at attempt ${limitedAt} (429, Retry-After, or lockout message); stopped immediately`, evidence, observations);
    }
    if (stoppedBy5xx) {
      return res('TIDAK BISA DIUJI', `Stopped at attempt ${attempts} after consecutive 5xx responses; cannot conclude whether lockout exists`, evidence, observations, 'Consecutive 5xx during login burst');
    }
    if (attempts === maxAttempts) {
      return res('TEMUAN', `${attempts} consecutive failed logins produced no 429, Retry-After, CAPTCHA, or lockout message`, evidence, observations);
    }
    return res('TIDAK BISA DIUJI', 'Login burst did not complete', evidence, observations, 'Probe request failed');
  },
};

const C2: CheckModule = {
  id: 'C2',
  prasyarat: (ctx) => Boolean(ctx.allowed && ctx.account && ctx.job.scope.loginEndpoint),
  async run(ctx) {
    const loginPath = ctx.job.scope.loginEndpoint;
    const account = ctx.account;
    if (!account) return res('TIDAK BISA DIUJI', 'Test account is required', [], undefined, 'Butuh satu akun uji');
    const evidence: EvidenceItem[] = [];
    const rounds: Array<{ status: boolean; message: boolean; timing: boolean }> = [];
    const wrongPassword = 'WrongProbePass!1';
    const unknownEmail = `pentest-nonexistent-${crypto.randomBytes(4).toString('hex')}@example.invalid`;
    for (let round = 1; round <= 3; round += 1) {
      const registered = await tryRequest(ctx, {
        path: loginPath,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: account.username, password: wrongPassword }),
        follow: false,
        label: `login enumeration registered round ${round}`,
        loginAttempt: 'C2',
        checkId: 'C2',
      });
      const unknown = await tryRequest(ctx, {
        path: loginPath,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: unknownEmail, password: wrongPassword }),
        follow: false,
        label: `login enumeration unknown round ${round}`,
        loginAttempt: 'C2',
        checkId: 'C2',
      });
      if (!registered.ok || !unknown.ok) {
        const detail = !registered.ok ? registered.error : !unknown.ok ? unknown.error : 'request failed';
        return res('TIDAK BISA DIUJI', `Login enumeration round ${round} failed: ${detail}`, evidence, undefined, 'Probe request failed');
      }
      const regText = bodyText(registered.result.response).trim();
      const unkText = bodyText(unknown.result.response).trim();
      const regMessage = regText.replace(/\s+/g, ' ').slice(0, 200);
      const unkMessage = unkText.replace(/\s+/g, ' ').slice(0, 200);
      const status = registered.result.response.status !== unknown.result.response.status;
      const message = regMessage !== unkMessage;
      const timing = Math.abs(registered.result.response.durationMs - unknown.result.response.durationMs) > 200;
      rounds.push({ status, message, timing });
      evidence.push(
        evidenceFromResult(`Round ${round}: registered test account (wrong password)`, registered.result, {
          note: `status=${registered.result.response.status}; ms=${registered.result.response.durationMs}; message="${safeExcerpt(regMessage, 100)}"`,
        }),
      );
      evidence.push(
        evidenceFromResult(`Round ${round}: non-existent account`, unknown.result, {
          note: `status=${unknown.result.response.status}; ms=${unknown.result.response.durationMs}; message="${safeExcerpt(unkMessage, 100)}"`,
        }),
      );
    }
    const consistent = {
      status: rounds.filter((round) => round.status).length >= 2,
      message: rounds.filter((round) => round.message).length >= 2,
      timing: rounds.filter((round) => round.timing).length >= 2,
    };
    const diffs: string[] = [];
    if (consistent.status) diffs.push('status code');
    if (consistent.message) diffs.push('error message');
    if (consistent.timing) diffs.push('response time (>200 ms)');
    if (diffs.length > 0) {
      return res('TEMUAN', `Login responses differ consistently for registered vs unknown accounts: ${diffs.join(', ')}`, evidence);
    }
    return res('BERSIH', 'Login responses for registered test account and unknown account are consistent across 3 rounds', evidence);
  },
};

export const modulesC: CheckModule[] = [C1, C2];
