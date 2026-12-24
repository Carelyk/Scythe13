import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import path from 'node:path';
import { ALL_MODULES } from '../src/checks/index';
import { JobManager } from '../src/jobManager';
import { expandRegistrations, type CheckModule } from '../src/registry';
import { ScheduleError, validateScheduleTiming } from '../src/schedule';
import { createAppServer } from '../src/server';
import { CATALOG, STRONG_JWT, TEST_PASSWORD, TEST_USERNAME, apiHeaders, makeTempDir, removeDir, scopeInput } from './helpers';

const tempDirs: string[] = [];
const servers: Array<{ stop: (force?: boolean) => void }> = [];

afterEach(() => {
  while (servers.length > 0) {
    try {
      servers.pop()?.stop(true);
    } catch {
      // Server already stopped.
    }
  }
  while (tempDirs.length > 0) removeDir(tempDirs.pop());
});

function tempDir(prefix = 'schedule-test-'): string {
  const dir = makeTempDir(prefix);
  tempDirs.push(dir);
  return dir;
}

function isolatedStoreFile(prefix = 'schedule-store-'): string {
  return path.join(tempDir(prefix), 'schedules.json');
}

function stubModules(overrides: Record<string, Partial<CheckModule>> = {}): CheckModule[] {
  return expandRegistrations(ALL_MODULES).expanded.map((mod) => {
    const override = overrides[mod.id];
    if (!override) {
      return {
        id: mod.id,
        prasyarat: () => false,
        prasyaratDetail: () => 'stubbed module is inactive in this test',
        run: async () => ({ status: 'TIDAK BISA DIUJI' as const, evidence: [], detail: 'stubbed module is inactive' }),
      };
    }
    return {
      id: mod.id,
      prasyarat: override.prasyarat ?? (() => true),
      ...(override.prasyaratDetail ? { prasyaratDetail: override.prasyaratDetail } : {}),
      run: override.run ?? (async () => ({ status: 'BERSIH' as const, evidence: [], detail: 'stub BERSIH' })),
    };
  });
}

function startTarget(): string {
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => new Response('ok', { status: 200 }) });
  servers.push(server);
  return `http://127.0.0.1:${server.port}/`;
}

function baseScope(target: string, outputDir: string): Record<string, unknown> {
  return scopeInput({
    target,
    outputDir,
    ratePerSecond: 2,
    maxRequests: 50,
    allowRaise: false,
  });
}

describe('Stage 4 schedule timing validation', () => {
  test('accepts once, daily, weekly, and monthly schedules with window and max duration; rejects bad inputs', () => {
    const once = validateScheduleTiming({
      frequency: 'once',
      scheduledAt: '2099-01-10T12:00:01.000Z',
      windowStart: '00:00',
      windowEnd: '24:00',
      maxDurationSeconds: 60,
    });
    expect(once.frequency).toBe('once');
    expect(once.scheduledAt).toBe('2099-01-10T12:00:01.000Z');
    expect(once.maxDurationSeconds).toBe(60);

    const daily = validateScheduleTiming({
      frequency: 'daily',
      timeOfDay: '10:30',
      windowStart: '09:00',
      windowEnd: '17:00',
      maxDurationSeconds: 120,
    });
    expect(daily.timeOfDay).toBe('10:30');

    const weekly = validateScheduleTiming({
      frequency: 'weekly',
      timeOfDay: '08:00',
      weekday: 2,
      windowStart: '08:00',
      windowEnd: '09:00',
      maxDurationSeconds: 30,
    });
    expect(weekly.weekday).toBe(2);

    const monthly = validateScheduleTiming({
      frequency: 'monthly',
      timeOfDay: '23:15',
      dayOfMonth: 31,
      windowStart: '22:00',
      windowEnd: '02:00',
      maxDurationSeconds: 300,
    });
    expect(monthly.dayOfMonth).toBe(31);

    expect(() =>
      validateScheduleTiming({ frequency: 'hourly', windowStart: '00:00', windowEnd: '01:00', maxDurationSeconds: 10 }),
    ).toThrow(ScheduleError);
    expect(() =>
      validateScheduleTiming({ frequency: 'daily', timeOfDay: '99:00', windowStart: '00:00', windowEnd: '01:00', maxDurationSeconds: 10 }),
    ).toThrow(ScheduleError);
    expect(() =>
      validateScheduleTiming({ frequency: 'weekly', timeOfDay: '08:00', weekday: 9, windowStart: '00:00', windowEnd: '01:00', maxDurationSeconds: 10 }),
    ).toThrow(ScheduleError);
    expect(() =>
      validateScheduleTiming({ frequency: 'monthly', timeOfDay: '08:00', dayOfMonth: 0, windowStart: '00:00', windowEnd: '01:00', maxDurationSeconds: 10 }),
    ).toThrow(ScheduleError);
    expect(() =>
      validateScheduleTiming({ frequency: 'daily', timeOfDay: '08:00', windowStart: '00:00', windowEnd: '01:00', maxDurationSeconds: 0 }),
    ).toThrow(ScheduleError);
    expect(() =>
      validateScheduleTiming({ frequency: 'once', scheduledAt: 'not-a-date', windowStart: '00:00', windowEnd: '01:00', maxDurationSeconds: 10 }),
    ).toThrow(ScheduleError);
  });
});

describe('Stage 4 scheduling runtime', () => {
  test('two consecutive scheduled runs with the same finding reopen TERVERIFIKASI as DIBUKA_LAGI, with separate archives and comparable index', async () => {
    const target = startTarget();
    const outputDir = tempDir('schedule-out-');
    const manager = new JobManager(CATALOG, {
      scheduleStoreFile: isolatedStoreFile(),
      modules: stubModules({
        A2: {
          prasyarat: () => true,
          async run() {
            return { status: 'TEMUAN' as const, detail: 'scheduled A2 finding', evidence: [] };
          },
        },
      }),
    });

    const schedule = manager.createSchedule({
      name: 'lifecycle daily',
      frequency: 'daily',
      timeOfDay: '10:00',
      windowStart: '00:00',
      windowEnd: '24:00',
      maxDurationSeconds: 60,
      scope: baseScope(target, outputDir),
    });
    expect(schedule.frequency).toBe('daily');
    expect(schedule.nextRunAt).toBeTruthy();
    expect(schedule.windowStart).toBe('00:00');
    expect(schedule.maxDurationSeconds).toBe(60);

    // Run 1 at the first scheduled slot.
    const firstSlot = new Date(schedule.nextRunAt as string);
    const tick1 = manager.tickSchedules(new Date(firstSlot.getTime() + 1000));
    expect(tick1.started.length).toBe(1);
    const run1 = await manager.waitForScheduleRun(tick1.started[0].id);
    expect(run1?.status).toBe('completed');
    const job1 = manager.getJob(run1?.jobId as string);
    expect(job1.status).toBe('completed');
    const findingId = Object.keys(job1.lifecycle ?? {})[0];
    expect(findingId).toMatch(/^A2-[0-9a-f]{8}$/);
    expect(job1.lifecycle?.[findingId]?.lifecycleStatus).toBe('DITEMUKAN');

    // Mark fixed and pass two clean retests so the finding is TERVERIFIKASI.
    manager.markFindingFixed(job1.id, findingId);
    await manager.retest(job1.id, { findingId, mode: 'manual', status: 'BERSIH', evidence: 'first clean retest' });
    expect(manager.getJob(job1.id).lifecycle?.[findingId]?.lifecycleStatus).toBe('DIUJI_ULANG');
    await manager.retest(job1.id, { findingId, mode: 'manual', status: 'BERSIH', evidence: 'second clean retest' });
    expect(manager.getJob(job1.id).lifecycle?.[findingId]?.lifecycleStatus).toBe('TERVERIFIKASI');

    // Run 2 at the next daily slot; the same finding recurs.
    const secondSlot = new Date(schedule.nextRunAt as string);
    expect(secondSlot.getTime()).toBeGreaterThan(firstSlot.getTime());
    const tick2 = manager.tickSchedules(new Date(secondSlot.getTime() + 1000));
    expect(tick2.started.length).toBe(1);
    const run2 = await manager.waitForScheduleRun(tick2.started[0].id);
    expect(run2?.status).toBe('completed');
    const job2 = manager.getJob(run2?.jobId as string);
    expect(job2.id).not.toBe(job1.id);
    expect(job2.results.A2.status).toBe('TEMUAN');
    expect(job2.lifecycle?.[findingId]?.lifecycleStatus).toBe('DIBUKA_LAGI');

    // Each run has its own archive folder and the schedule index is comparable.
    expect(run1?.archiveDir).toBe(job1.jobDir);
    expect(run2?.archiveDir).toBe(job2.jobDir);
    expect(run1?.archiveDir).not.toBe(run2?.archiveDir);
    expect(fs.existsSync(run1?.archiveDir as string)).toBe(true);
    expect(fs.existsSync(run2?.archiveDir as string)).toBe(true);
    const index = JSON.parse(fs.readFileSync(schedule.indexFile, 'utf8'));
    expect(index.scheduleId).toBe(schedule.id);
    expect(index.runs.length).toBe(2);
    expect(index.runs[0].counts.temuan).toBeGreaterThan(0);
    expect(index.runs[1].findingLifecycle[findingId]).toBe('DIBUKA_LAGI');
    expect(index.note).toContain('Signed comparable run index');
    expect(index.signatureAlgorithm).toBe('ed25519');
    expect(index.signature).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(schedule.runs.filter((run) => run.status === 'completed').length).toBe(2);
  }, 20000);

  test('skips and records a run when the previous run is still running, and enforces max duration', async () => {
    const target = startTarget();
    const outputDir = tempDir('schedule-skip-');
    const manager = new JobManager(CATALOG, {
      scheduleStoreFile: isolatedStoreFile(),
      modules: stubModules({
        A4: {
          prasyarat: () => true,
          async run() {
            await Bun.sleep(600);
            return { status: 'BERSIH' as const, detail: 'slow scheduled check', evidence: [] };
          },
        },
      }),
    });

    const schedule = manager.createSchedule({
      name: 'slow daily',
      frequency: 'daily',
      timeOfDay: '11:00',
      windowStart: '00:00',
      windowEnd: '24:00',
      maxDurationSeconds: 60,
      scope: baseScope(target, outputDir),
    });
    const slot = new Date(schedule.nextRunAt as string);
    const first = manager.tickSchedules(new Date(slot.getTime() + 1000));
    expect(first.started.length).toBe(1);
    // The next daily slot arrives while the previous run is still running.
    const nextSlot = new Date(schedule.nextRunAt as string);
    const during = manager.tickSchedules(new Date(nextSlot.getTime() + 1000));
    expect(during.started.length).toBe(0);
    expect(during.skipped.length).toBe(1);
    expect(during.skipped[0].status).toBe('skipped');
    expect(during.skipped[0].reason).toContain('previous run still running');
    expect(schedule.runs.some((run) => run.status === 'skipped')).toBe(true);
    const firstRun = await manager.waitForScheduleRun(first.started[0].id);
    expect(firstRun?.status).toBe('completed');
    const stored = JSON.parse(fs.readFileSync(schedule.indexFile, 'utf8'));
    expect(stored.runs.some((run: { status: string }) => run.status === 'skipped')).toBe(true);

    // Max duration stops a run that overruns its limit.
    const outputDir2 = tempDir('schedule-max-');
    const manager2 = new JobManager(CATALOG, {
      scheduleStoreFile: isolatedStoreFile(),
      modules: stubModules({
        A4: {
          prasyarat: () => true,
          async run() {
            await Bun.sleep(1800);
            return { status: 'BERSIH' as const, detail: 'very slow', evidence: [] };
          },
        },
      }),
    });
    const capped = manager2.createSchedule({
      name: 'capped',
      frequency: 'daily',
      timeOfDay: '10:00',
      windowStart: '00:00',
      windowEnd: '24:00',
      maxDurationSeconds: 1,
      scope: baseScope(target, outputDir2),
    });
    const cappedSlot = new Date(capped.nextRunAt as string);
    const started = manager2.tickSchedules(new Date(cappedSlot.getTime() + 1000));
    expect(started.started.length).toBe(1);
    const cappedRun = await manager2.waitForScheduleRun(started.started[0].id);
    expect(cappedRun?.status).toBe('stopped');
    expect(cappedRun?.reason).toContain('Schedule maximum duration reached');
    const cappedIndex = JSON.parse(fs.readFileSync(capped.indexFile, 'utf8'));
    expect(cappedIndex.runs[0].status).toBe('stopped');
  }, 20000);

  test('records skipped when the tick is outside the declared time window and exposes schedule API routes', async () => {
    const target = startTarget();
    const outputDir = tempDir('schedule-window-');
    const manager = new JobManager(CATALOG, { modules: stubModules(), scheduleStoreFile: isolatedStoreFile() });
    const scheduledAt = new Date(2099, 0, 10, 12, 0, 1).toISOString();
    const schedule = manager.createSchedule({
      name: 'narrow window',
      frequency: 'once',
      scheduledAt,
      windowStart: '03:00',
      windowEnd: '03:05',
      maxDurationSeconds: 30,
      scope: baseScope(target, outputDir),
    });
    expect(schedule.nextRunAt).toBe(scheduledAt);
    const tick = manager.tickSchedules(new Date(2099, 0, 10, 12, 0, 2));
    expect(tick.started.length).toBe(0);
    expect(tick.skipped.length).toBe(1);
    expect(tick.skipped[0].status).toBe('skipped');
    expect(tick.skipped[0].reason).toContain('outside declared time window');
    expect(schedule.nextRunAt).toBeUndefined();

    const handle = createAppServer({
      port: 0,
      token: 'schedule-token-xyz',
      scheduleStoreFile: isolatedStoreFile(),
    });
    servers.push(handle.server);
    const createRes = await fetch(`${handle.url}/api/schedules`, {
      method: 'POST',
      headers: { ...apiHeaders(handle), 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'api daily',
        frequency: 'daily',
        timeOfDay: '10:00',
        windowStart: '00:00',
        windowEnd: '24:00',
        maxDurationSeconds: 60,
        scope: baseScope(target, tempDir('schedule-api-out-')),
      }),
    });
    expect(createRes.status).toBe(201);
    const created = await createRes.json();
    expect(created.schedule.id).toMatch(/^sched-/);
    expect(created.schedule.frequency).toBe('daily');
    const listRes = await fetch(`${handle.url}/api/schedules`, { headers: apiHeaders(handle) });
    expect(listRes.status).toBe(200);
    const list = await listRes.json();
    expect(list.schedules.length).toBe(1);
    expect(list.schedules[0].id).toBe(created.schedule.id);
    const getRes = await fetch(`${handle.url}/api/schedules/${created.schedule.id}`, { headers: apiHeaders(handle) });
    expect(getRes.status).toBe(200);

    const badRes = await fetch(`${handle.url}/api/schedules`, {
      method: 'POST',
      headers: { ...apiHeaders(handle), 'Content-Type': 'application/json' },
      body: JSON.stringify({ frequency: 'hourly', windowStart: '00:00', windowEnd: '01:00', maxDurationSeconds: 10, scope: {} }),
    });
    expect(badRes.status).toBe(400);
  });

  test('exposes schedule controls in the page UI with complete English and Indonesian labels', async () => {
    const handle = createAppServer({
      port: 0,
      token: 'schedule-ui-token',
      scheduleStoreFile: isolatedStoreFile(),
    });
    servers.push(handle.server);
    const html = await (await fetch(`${handle.url}/`)).text();
    for (const id of [
      'schedule-card',
      'schedule-name',
      'schedule-frequency',
      'schedule-scheduled-at',
      'schedule-time-of-day',
      'schedule-weekday',
      'schedule-day-of-month',
      'schedule-window-start',
      'schedule-window-end',
      'schedule-max-duration',
      'schedule-create-btn',
      'schedule-tick-btn',
      'schedule-refresh-btn',
      'schedule-list',
      'schedule-notice',
    ]) {
      expect(html).toContain(`id="${id}"`);
    }
    expect(html).toContain('data-i18n="schedule.title"');
    expect(html).toContain('data-i18n="schedule.hint"');

    const script = await (await fetch(`${handle.url}/app.js`)).text();
    for (const token of [
      '/api/schedules',
      'buildSchedulePayload',
      'updateScheduleFrequencyFields',
      'loadSchedules',
      'renderSchedules',
      'ensureAccountSealed',
    ]) {
      expect(script).toContain(token);
    }

    const i18nBody = await (await fetch(`${handle.url}/i18n.js`)).text();
    const sandbox: { window: Record<string, unknown> } = { window: {} };
    new Function('window', i18nBody)(sandbox.window);
    const appI18n = sandbox.window.APP_I18N as {
      dictionaries: Record<string, Record<string, unknown>>;
    };
    const lookup = (dict: Record<string, unknown>, key: string): string | undefined => {
      let value: unknown = dict;
      for (const part of key.split('.')) {
        if (!value || typeof value !== 'object' || Array.isArray(value) || !(part in value)) return undefined;
        value = (value as Record<string, unknown>)[part];
      }
      return typeof value === 'string' ? value : undefined;
    };
    const flatten = (obj: Record<string, unknown>, prefix = ''): string[] =>
      Object.entries(obj).flatMap(([key, value]) => {
        const next = prefix ? `${prefix}.${key}` : key;
        return value && typeof value === 'object'
          ? flatten(value as Record<string, unknown>, next)
          : [next];
      });

    for (const lang of ['en', 'id']) {
      const dict = appI18n.dictionaries[lang];
      expect(dict).toBeDefined();
      for (const key of [
        'schedule.title',
        'schedule.hint',
        'schedule.frequency',
        'schedule.create',
        'schedule.tick',
        'schedule.refresh',
        'schedule.empty',
        'schedule.created',
        'schedule.ticked',
        'schedule.freq.once',
        'schedule.freq.daily',
        'schedule.freq.weekly',
        'schedule.freq.monthly',
        'schedule.runLine',
      ]) {
        expect(lookup(dict, key)).toBeTruthy();
      }
    }

    // Every static data-i18n key in the page resolves in both languages.
    const staticKeys = new Set<string>();
    for (const match of html.matchAll(/data-i18n="([^"]+)"/g)) staticKeys.add(match[1]);
    expect(staticKeys.size).toBeGreaterThan(10);
    for (const key of staticKeys) {
      expect(lookup(appI18n.dictionaries.en, key)).toBeTruthy();
      expect(lookup(appI18n.dictionaries.id, key)).toBeTruthy();
    }

    const enKeys = flatten(appI18n.dictionaries.en.schedule as Record<string, unknown>).sort();
    const idKeys = flatten(appI18n.dictionaries.id.schedule as Record<string, unknown>).sort();
    expect(enKeys).toEqual(idKeys);
    expect(enKeys.length).toBeGreaterThan(20);
  });

  test('seals raw schedule credentials and never returns or writes them through the schedule API or index', async () => {
    const target = startTarget();
    const outputDir = tempDir('schedule-secret-');
    const scheduleStoreFile = isolatedStoreFile('schedule-secret-store-');
    const handle = createAppServer({ port: 0, token: 'schedule-secret-token', scheduleStoreFile });
    servers.push(handle.server);

    const createRes = await fetch(`${handle.url}/api/schedules`, {
      method: 'POST',
      headers: { ...apiHeaders(handle), 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'sealed schedule',
        frequency: 'daily',
        timeOfDay: '10:00',
        windowStart: '00:00',
        windowEnd: '24:00',
        maxDurationSeconds: 60,
        scope: scopeInput({
          target,
          outputDir,
          ratePerSecond: 2,
          maxRequests: 50,
          allowRaise: false,
          accountUsername: TEST_USERNAME,
          accountPassword: TEST_PASSWORD,
          jwtToken: STRONG_JWT,
          loginEndpoint: '/api/login',
        }),
      }),
    });
    expect(createRes.status).toBe(201);
    const createText = await createRes.text();
    expect(createText).not.toContain(TEST_USERNAME);
    expect(createText).not.toContain(TEST_PASSWORD);
    expect(createText).not.toContain(STRONG_JWT);
    const created = JSON.parse(createText);
    expect(created.schedule.scope.accountId).toMatch(/^acct-[0-9a-f]{16}$/);
    expect(created.schedule.scope.accountUsername).toBeUndefined();
    expect(created.schedule.scope.accountPassword).toBeUndefined();
    expect(created.schedule.scope.jwtToken).toBeUndefined();
    expect(created.schedule.jwtRequired).toBe(true);

    const listRes = await fetch(`${handle.url}/api/schedules`, { headers: apiHeaders(handle) });
    const listText = await listRes.text();
    expect(listText).not.toContain(TEST_USERNAME);
    expect(listText).not.toContain(TEST_PASSWORD);
    expect(listText).not.toContain(STRONG_JWT);

    const getRes = await fetch(`${handle.url}/api/schedules/${created.schedule.id}`, { headers: apiHeaders(handle) });
    const getText = await getRes.text();
    expect(getText).not.toContain(TEST_USERNAME);
    expect(getText).not.toContain(TEST_PASSWORD);
    expect(getText).not.toContain(STRONG_JWT);

    const indexText = fs.readFileSync(created.schedule.indexFile, 'utf8');
    expect(indexText).not.toContain(TEST_USERNAME);
    expect(indexText).not.toContain(TEST_PASSWORD);
    expect(indexText).not.toContain(STRONG_JWT);
    expect(indexText).toContain('"signatureAlgorithm": "ed25519"');
    expect(indexText).toContain('"signature":');

    const scheduleFile = path.join(path.dirname(created.schedule.indexFile), 'schedule.json');
    const scheduleText = fs.readFileSync(scheduleFile, 'utf8');
    expect(scheduleText).not.toContain(TEST_USERNAME);
    expect(scheduleText).not.toContain(TEST_PASSWORD);
    expect(scheduleText).not.toContain(STRONG_JWT);
    expect(scheduleText).toContain('"accountId"');
    const persisted = JSON.parse(scheduleText);
    expect(persisted.scope.accountUsername).toBeUndefined();
    expect(persisted.scope.accountPassword).toBeUndefined();
    expect(persisted.scope.jwtToken).toBeUndefined();
    expect(persisted.jwtRequired).toBe(true);
    expect(persisted.signatureAlgorithm).toBe('ed25519');
    expect(persisted.signature).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(persisted.note.toLowerCase()).toContain('signed persisted schedule metadata');

    const registryText = fs.readFileSync(scheduleStoreFile, 'utf8');
    expect(registryText).not.toContain(TEST_USERNAME);
    expect(registryText).not.toContain(TEST_PASSWORD);
    expect(registryText).not.toContain(STRONG_JWT);
    const registry = JSON.parse(registryText);
    expect(registry.signatureAlgorithm).toBe('ed25519');
    expect(registry.signature).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  test('persists schedules to disk and reloads them with state and runs after restart', async () => {
    const target = startTarget();
    const outputDir = tempDir('schedule-persist-out-');
    const scheduleStoreFile = isolatedStoreFile('schedule-persist-store-');
    const manager1 = new JobManager(CATALOG, {
      scheduleStoreFile,
      modules: stubModules({
        A2: {
          prasyarat: () => true,
          async run() {
            return { status: 'TEMUAN' as const, detail: 'scheduled A2 finding', evidence: [] };
          },
        },
      }),
    });
    const schedule = manager1.createSchedule({
      name: 'persisted daily',
      frequency: 'daily',
      timeOfDay: '10:00',
      windowStart: '00:00',
      windowEnd: '24:00',
      maxDurationSeconds: 60,
      scope: baseScope(target, outputDir),
    });
    const firstSlot = new Date(schedule.nextRunAt as string);
    const tick1 = manager1.tickSchedules(new Date(firstSlot.getTime() + 1000));
    expect(tick1.started.length).toBe(1);
    const run1 = await manager1.waitForScheduleRun(tick1.started[0].id);
    expect(run1?.status).toBe('completed');

    const scheduleFile = path.join(path.dirname(schedule.indexFile), 'schedule.json');
    expect(fs.existsSync(scheduleFile)).toBe(true);
    const persisted = JSON.parse(fs.readFileSync(scheduleFile, 'utf8'));
    expect(persisted.id).toBe(schedule.id);
    expect(persisted.frequency).toBe('daily');
    expect(persisted.timeOfDay).toBe('10:00');
    expect(persisted.scope.target).toBe(target);
    expect(persisted.scope.outputDir).toBe(outputDir);
    expect(persisted.runs.length).toBe(1);
    expect(persisted.signatureAlgorithm).toBe('ed25519');
    expect(persisted.note.toLowerCase()).toContain('signed persisted schedule metadata');
    const registry = JSON.parse(fs.readFileSync(scheduleStoreFile, 'utf8'));
    expect(registry.entries.some((entry: { id: string }) => entry.id === schedule.id)).toBe(true);
    expect(registry.signatureAlgorithm).toBe('ed25519');
    expect(registry.note.toLowerCase()).toContain('signed registry');

    // A brand-new manager in the same process simulates a restart: only the
    // disk store and schedule file are available.
    const manager2 = new JobManager(CATALOG, { scheduleStoreFile, modules: stubModules() });
    const reloaded = manager2.listSchedules();
    expect(reloaded.length).toBe(1);
    expect(reloaded[0].id).toBe(schedule.id);
    expect(reloaded[0].name).toBe('persisted daily');
    expect(reloaded[0].frequency).toBe('daily');
    expect(reloaded[0].timeOfDay).toBe('10:00');
    expect(reloaded[0].windowStart).toBe('00:00');
    expect(reloaded[0].windowEnd).toBe('24:00');
    expect(reloaded[0].maxDurationSeconds).toBe(60);
    expect(reloaded[0].nextRunAt).toBe(schedule.nextRunAt);
    expect(reloaded[0].scope.target).toBe(target);
    expect(reloaded[0].scope.outputDir).toBe(outputDir);
    expect(reloaded[0].runs.length).toBe(1);
    expect(reloaded[0].runs[0].jobId).toBe(run1?.jobId);

    const secondSlot = new Date(reloaded[0].nextRunAt as string);
    const tick2 = manager2.tickSchedules(new Date(secondSlot.getTime() + 1000));
    expect(tick2.started.length).toBe(1);
    const run2 = await manager2.waitForScheduleRun(tick2.started[0].id);
    expect(run2?.status).toBe('completed');
    expect(reloaded[0].runs.length).toBe(2);
  }, 20000);

  test('reload skips lost in-memory secrets and tolerates corrupt or missing schedule files', async () => {
    const target = startTarget();
    const outputDir = tempDir('schedule-reload-secret-');
    const scheduleStoreFile = isolatedStoreFile('schedule-reload-store-');
    const manager1 = new JobManager(CATALOG, {
      scheduleStoreFile,
      modules: stubModules(),
    });
    const schedule = manager1.createSchedule({
      name: 'jwt daily',
      frequency: 'daily',
      timeOfDay: '10:00',
      windowStart: '00:00',
      windowEnd: '24:00',
      maxDurationSeconds: 60,
      scope: { ...baseScope(target, outputDir), jwtToken: STRONG_JWT },
    });
    const scheduleFile = path.join(path.dirname(schedule.indexFile), 'schedule.json');
    expect(fs.readFileSync(scheduleFile, 'utf8')).not.toContain(STRONG_JWT);

    const manager2 = new JobManager(CATALOG, { scheduleStoreFile, modules: stubModules() });
    const reloaded = manager2.getSchedule(schedule.id);
    expect(reloaded.jwtRequired).toBe(true);
    const slot = new Date(reloaded.nextRunAt as string);
    const tick = manager2.tickSchedules(new Date(slot.getTime() + 1000));
    expect(tick.started.length).toBe(0);
    expect(tick.skipped.length).toBe(1);
    expect(tick.skipped[0].reason).toContain('sealed JWT');

    fs.writeFileSync(scheduleFile, '{broken json', 'utf8');
    const manager3 = new JobManager(CATALOG, { scheduleStoreFile, modules: stubModules() });
    expect(manager3.listSchedules().length).toBe(0);

    fs.writeFileSync(scheduleStoreFile, 'not json', 'utf8');
    const manager4 = new JobManager(CATALOG, { scheduleStoreFile, modules: stubModules() });
    expect(manager4.listSchedules().length).toBe(0);

    const missingStore = new JobManager(CATALOG, {
      scheduleStoreFile: path.join(tempDir('schedule-missing-store-'), 'missing.json'),
      modules: stubModules(),
    });
    expect(missingStore.listSchedules().length).toBe(0);
  });
});
