/** Interactive MITRE ATT&CK matrix with observed-technique tinting. */

import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { FileJson, Layers, ShieldAlert } from 'lucide-react';
import { Card, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { EmptyState, InlineSpinner } from '@/components/ui/Feedback';
import { Select, Toggle } from '@/components/ui/Input';
import { PageHeader } from '@/components/shared';
import { RangePicker } from '@/components/RangePicker';
import { useAttackMatrix, useTechniqueSessions } from '@/api/hooks';
import { useRange } from '@/lib/range';
import { fmtNum, timeAgo } from '@/lib/format';
import { downloadFile } from '@/lib/api';
import { useToast } from '@/lib/toast';

export default function AttackPage() {
  const { range } = useRange();
  const [searchParams, setSearchParams] = useSearchParams();
  const focus = searchParams.get('focus');
  const { data, isLoading } = useAttackMatrix(range);
  const { data: detail } = useTechniqueSessions(focus, range);
  const { toast } = useToast();
  const [onlyObserved, setOnlyObserved] = useState(false);
  const [minConf, setMinConf] = useState(0);

  const maxObs = useMemo(() => {
    if (!data) return 1;
    return Math.max(1, ...Object.values(data.observations).map((o) => o.count));
  }, [data]);

  function selectTechnique(id: string | null) {
    setSearchParams(id ? { focus: id } : {}, { replace: true });
  }

  async function exportLayer() {
    try {
      await downloadFile(`/api/attack/layer?range=${range}`, 'honeypot-attack-layer.json');
      toast('ATT&CK Navigator layer downloaded.');
    } catch {
      toast('Export failed.');
    }
  }

  return (
    <>
      <PageHeader
        title="MITRE ATT&CK"
        subtitle="Observed behavior mapped to tactics and techniques — evidence-based, with confidence levels"
        actions={
          <>
            <RangePicker />
            <Button icon={<FileJson className="h-4 w-4" />} onClick={() => void exportLayer()}>
              Export layer
            </Button>
          </>
        }
      />

      {isLoading || !data ? (
        <Card>
          <InlineSpinner label="Loading matrix…" />
        </Card>
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Badge tone="accent" dot>
                {data.observedCount} of {data.totalTechniques} techniques observed
              </Badge>
              <span className="text-xs text-ink-faint">Range-tinted by observation count</span>
            </div>
            <div className="flex items-center gap-4">
              <span className="flex items-center gap-1.5 text-[11px] text-ink-faint">
                Less
                {[0.15, 0.35, 0.6, 0.85, 1].map((o) => (
                  <span key={o} className="h-3 w-3 rounded" style={{ background: `rgba(40, 76, 115, ${o})` }} />
                ))}
                More
              </span>
              <label className="flex items-center gap-2 text-[13px] text-ink-muted">
                <Toggle checked={onlyObserved} onChange={setOnlyObserved} label="Only observed techniques" />
                Only observed
              </label>
              <Select value={String(minConf)} onChange={(e) => setMinConf(Number(e.target.value))} className="h-8 w-36 text-xs" aria-label="Minimum confidence">
                <option value="0">Any confidence</option>
                <option value="60">≥ 60% confidence</option>
                <option value="75">≥ 75% confidence</option>
                <option value="90">≥ 90% confidence</option>
              </Select>
            </div>
          </div>

          <div className="flex gap-4">
            {/* Matrix */}
            <Card className="min-w-0 flex-1 overflow-x-auto">
              <div className="flex min-w-max gap-1 p-2">
                {data.tactics.map((tactic) => {
                  const techs = data.techniques.filter((t) => t.tacticIds.includes(tactic.id));
                  const observed = techs.filter((t) => data.observations[t.id]).length;
                  return (
                    <div key={tactic.id} className="w-[196px] shrink-0">
                      <a
                        href={tactic.url}
                        target="_blank"
                        rel="noreferrer"
                        className="mb-1.5 block rounded-lg bg-accent-600 px-3 py-2 text-center text-[12px] font-semibold text-white transition-colors hover:bg-accent-700"
                      >
                        {tactic.name}
                        <span className="ml-1.5 font-normal text-white/60">
                          {observed}/{techs.length}
                        </span>
                      </a>
                      <div className="space-y-1">
                        {techs.map((tech) => {
                          const obs = data.observations[tech.id];
                          if (onlyObserved && !obs) return null;
                          if (obs && obs.confidence < minConf) return null;
                          const intensity = obs ? 0.1 + 0.65 * (obs.count / maxObs) : 0;
                          const active = focus === tech.id;
                          return (
                            <button
                              key={tech.id}
                              onClick={() => selectTechnique(tech.id)}
                              title={tech.name}
                              className={`flex w-full items-center gap-2 rounded-md border px-2 py-1.5 text-left transition-all ${
                                active
                                  ? 'border-accent-600 ring-2 ring-accent/25'
                                  : obs
                                    ? 'border-transparent hover:border-accent-200'
                                    : 'border-line-subtle hover:border-accent-200'
                              }`}
                              style={{ background: obs ? `rgba(40, 76, 115, ${intensity})` : 'transparent' }}
                            >
                              <span
                                className={`mono shrink-0 text-[10.5px] font-medium ${
                                  obs && intensity > 0.5 ? 'text-white' : obs ? 'text-accent-800' : 'text-ink-faint'
                                }`}
                              >
                                {tech.id}
                              </span>
                              <span
                                className={`min-w-0 flex-1 truncate text-[11px] ${
                                  obs && intensity > 0.5 ? 'text-white' : obs ? 'text-ink' : 'text-ink-faint'
                                }`}
                              >
                                {tech.name}
                              </span>
                              {obs && (
                                <span
                                  className={`shrink-0 text-[10px] font-semibold tabular-nums ${
                                    intensity > 0.5 ? 'text-white/80' : 'text-accent-700'
                                  }`}
                                >
                                  {obs.count > 999 ? `${Math.round(obs.count / 1000)}k` : obs.count}
                                </span>
                              )}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
            </Card>

            {/* Technique detail */}
            {focus && detail && (
              <Card className="hidden w-[330px] shrink-0 overflow-y-auto 2xl:block">
                <div className="p-5">
                  <div className="flex items-start justify-between">
                    <div>
                      <p className="mono text-[13px] font-semibold text-accent-700">{detail.technique.id}</p>
                      <h3 className="mt-0.5 text-[16px] font-semibold leading-6 text-ink">{detail.technique.name}</h3>
                    </div>
                    <Button size="sm" variant="ghost" onClick={() => selectTechnique(null)}>
                      Close
                    </Button>
                  </div>

                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {detail.technique.tacticIds.map((tid) => (
                      <Badge key={tid} tone="accent">
                        {data.tactics.find((t) => t.id === tid)?.name ?? tid}
                      </Badge>
                    ))}
                  </div>

                  <p className="mt-3 text-[13px] leading-5 text-ink-muted">{detail.technique.description}</p>

                  <div className="mt-4 rounded-xl border border-line p-3.5">
                    <p className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink-faint">
                      <Layers className="h-3.5 w-3.5" /> Observations
                    </p>
                    {(() => {
                      const obs = data.observations[detail.technique.id];
                      if (!obs) return <p className="text-[13px] text-ink-muted">Not observed in the selected range.</p>;
                      return (
                        <div className="space-y-1.5">
                          <Row label="Event observations" value={fmtNum(obs.count)} />
                          <Row label="Sessions" value={fmtNum(obs.sessionCount)} />
                          <Row label="Confidence" value={`${obs.confidence}%`} />
                          <Row label="Last observed" value={timeAgo(obs.lastObserved)} />
                        </div>
                      );
                    })()}
                  </div>

                  <div className="mt-3 rounded-xl border border-line p-3.5">
                    <p className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink-faint">
                      <ShieldAlert className="h-3.5 w-3.5" /> Detection hint
                    </p>
                    <p className="text-[12.5px] leading-5 text-ink-muted">{detail.technique.detectionHint}</p>
                    <p className="mt-2 text-[11px] text-ink-faint">Platforms: {detail.technique.platforms.join(', ')}</p>
                  </div>

                  <div className="mt-3">
                    <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-ink-faint">Related sessions</p>
                    {detail.sessions.length === 0 ? (
                      <p className="text-[13px] text-ink-muted">No sessions in range.</p>
                    ) : (
                      <div className="space-y-1.5">
                        {detail.sessions.map((s) => (
                          <Link
                            key={s.id}
                            to={`/sessions?id=${s.id}`}
                            className="flex items-center justify-between gap-2 rounded-lg border border-line-subtle px-2.5 py-2 transition-colors hover:border-accent-200 hover:bg-accent-50"
                          >
                            <span className="mono text-[11.5px] text-ink">{s.id}</span>
                            <span className="min-w-0 flex-1 truncate text-[11.5px] text-ink-muted">{s.classification}</span>
                            <span className="shrink-0 text-[11px] text-ink-faint">{timeAgo(s.startedAt)}</span>
                          </Link>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </Card>
            )}
          </div>

          {/* Technique detail fallback for narrow viewports */}
          {focus && detail && (
            <Card className="mt-4 2xl:hidden">
              <CardHeader title={`${detail.technique.id} — ${detail.technique.name}`} subtitle={detail.technique.description} />
              <div className="px-5 pb-5">
                <EmptyState
                  title="Full detail available on wide screens"
                  hint="Open this page on a wider display for the complete technique panel with related sessions."
                />
              </div>
            </Card>
          )}
        </>
      )}
    </>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <span className="text-[12.5px] text-ink-muted">{label}</span>
      <span className="text-[12.5px] font-medium tabular-nums text-ink">{value}</span>
    </div>
  );
}
