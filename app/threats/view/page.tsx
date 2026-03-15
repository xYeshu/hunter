'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { Suspense } from 'react';

interface ThreatDetail {
  id: string;
  name: string;
  folderName: string;
  queries: string[];
  iocs: {
    ips: string[];
    domains: string[];
    hashes: {
      md5: string[];
      sha1: string[];
      sha256: string[];
    };
    urls: string[];
  };
  references: string[];
  mitre: string[];
  stats: {
    queryCount: number;
    ipCount: number;
    domainCount: number;
    hashCount: number;
    referenceCount: number;
    mitreCount: number;
  };
}

function highlightQuery(query: string): string {
  const KEYWORDS = new Set(['index', 'AND', 'OR', 'NOT', 'IN', 'NULL', 'LIKE']);
  const FUNCTIONS = new Set(['rg_functionality']);
  
  const escHtml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

  // Single-pass tokenizer
  const result: string[] = [];
  let i = 0;

  while (i < query.length) {
    // Handle quoted strings
    if (query[i] === '"') {
      let j = i + 1;
      while (j < query.length && query[j] !== '"') j++;
      const content = query.slice(i + 1, j);
      result.push(`"<span class="token-string">${escHtml(content)}</span>"`);
      i = j + 1;
      continue;
    }

    // Handle parentheses and commas
    if ('(),'.includes(query[i])) {
      result.push(escHtml(query[i]));
      i++;
      continue;
    }

    // Handle whitespace
    if (/\s/.test(query[i])) {
      let j = i;
      while (j < query.length && /\s/.test(query[j])) j++;
      result.push(query.slice(i, j));
      i = j;
      continue;
    }

    // Handle words/identifiers
    if (/[a-zA-Z_]/.test(query[i])) {
      let j = i;
      while (j < query.length && /[a-zA-Z0-9_./]/.test(query[j])) j++;
      const word = query.slice(i, j);

      // Check what follows the word
      const rest = query.slice(j);
      
      if (KEYWORDS.has(word)) {
        result.push(`<span class="token-keyword">${escHtml(word)}</span>`);
      } else if (FUNCTIONS.has(word)) {
        result.push(`<span class="token-function">${escHtml(word)}</span>`);
      } else if (/^\s*(?:=|!=)/.test(rest)) {
        result.push(`<span class="token-field">${escHtml(word)}</span>`);
      } else {
        result.push(escHtml(word));
      }
      i = j;
      continue;
    }

    // Handle everything else (operators, numbers, etc.)
    result.push(escHtml(query[i]));
    i++;
  }

  return result.join('');
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <button
      onClick={handleCopy}
      className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-all ${
        copied
          ? 'bg-success/20 text-success'
          : 'bg-bg-hover text-text-secondary hover:text-text-primary hover:bg-bg-tertiary'
      }`}
    >
      {copied ? (
        <>
          <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 13l4 4L19 7" />
          </svg>
          Copied!
        </>
      ) : (
        <>
          <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z" />
          </svg>
          Copy
        </>
      )}
    </button>
  );
}

function QuerySection({ queries }: { queries: string[] }) {
  const [expanded, setExpanded] = useState(false);
  const displayQueries = expanded ? queries : queries.slice(0, 5);

  return (
    <div className="space-y-3">
      {displayQueries.map((query, idx) => (
        <div key={idx} className="query-block group">
          <div className="flex items-center justify-between px-4 py-2 border-b border-border">
            <span className="text-xs text-text-muted font-mono">Query #{idx + 1}</span>
            <CopyButton text={query} />
          </div>
          <pre className="p-4 overflow-x-auto">
            <code dangerouslySetInnerHTML={{ __html: highlightQuery(query) }} />
          </pre>
        </div>
      ))}
      {queries.length > 5 && (
        <button
          onClick={() => setExpanded(!expanded)}
          className="w-full py-2.5 bg-bg-card border border-border rounded-lg text-sm text-text-secondary hover:text-text-primary hover:border-accent transition-all"
        >
          {expanded ? 'Show fewer queries' : `Show all ${queries.length} queries`}
        </button>
      )}
    </div>
  );
}

function IOCTable({ title, items, type }: { title: string; items: string[]; type: string }) {
  const [showAll, setShowAll] = useState(false);
  if (items.length === 0) return null;
  const display = showAll ? items : items.slice(0, 20);

  return (
    <div className="bg-bg-card border border-border rounded-xl overflow-hidden">
      <div className="px-4 py-3 border-b border-border flex items-center justify-between">
        <div className="flex items-center gap-2">
          <div className={`w-2 h-2 rounded-full ${
            type === 'ip' ? 'bg-danger' : type === 'domain' ? 'bg-warning' : 'bg-accent'
          }`} />
          <h4 className="text-sm font-medium text-text-primary">{title}</h4>
          <span className="text-xs text-text-muted">({items.length})</span>
        </div>
        <CopyButton text={items.join('\n')} />
      </div>
      <div className="max-h-80 overflow-y-auto">
        <table className="ioc-table">
          <thead>
            <tr>
              <th className="w-12">#</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            {display.map((item, idx) => (
              <tr key={idx}>
                <td className="text-text-muted">{idx + 1}</td>
                <td className="break-all">{item}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {items.length > 20 && !showAll && (
        <button
          onClick={() => setShowAll(true)}
          className="w-full py-2 text-xs text-text-secondary hover:text-accent border-t border-border transition-colors"
        >
          Show all {items.length} entries
        </button>
      )}
    </div>
  );
}

function ThreatDetailContent() {
  const searchParams = useSearchParams();
  const slug = searchParams.get('id') || '';
  const [threat, setThreat] = useState<ThreatDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [activeTab, setActiveTab] = useState<'queries' | 'iocs' | 'references'>('queries');

  useEffect(() => {
    if (!slug) return;
    fetch(`/data/threats/${slug}.json`)
      .then(r => {
        if (!r.ok) throw new Error('Not found');
        return r.json();
      })
      .then(data => {
        setThreat(data);
        setLoading(false);
      })
      .catch(() => {
        setError(true);
        setLoading(false);
      });
  }, [slug]);

  if (loading) {
    return (
      <div className="p-6 md:p-8 max-w-5xl mx-auto">
        <div className="skeleton h-8 w-1/2 mb-4" />
        <div className="skeleton h-4 w-1/3 mb-8" />
        <div className="skeleton h-40 w-full mb-4" />
        <div className="skeleton h-40 w-full" />
      </div>
    );
  }

  if (error || !threat) {
    return (
      <div className="p-6 md:p-8 max-w-5xl mx-auto text-center py-20">
        <p className="text-text-muted text-lg mb-4">Threat group not found</p>
        <Link href="/threats/" className="text-accent hover:underline">← Back to all threats</Link>
      </div>
    );
  }

  const totalIOCs = threat.iocs.ips.length + threat.iocs.domains.length +
    threat.iocs.hashes.md5.length + threat.iocs.hashes.sha1.length + threat.iocs.hashes.sha256.length;

  return (
    <div className="p-6 md:p-8 max-w-5xl mx-auto">
      {/* Breadcrumb */}
      <div className="flex items-center gap-2 text-xs text-text-muted mb-6">
        <Link href="/" className="hover:text-text-secondary transition-colors">Dashboard</Link>
        <span>/</span>
        <Link href="/threats/" className="hover:text-text-secondary transition-colors">Threats</Link>
        <span>/</span>
        <span className="text-text-secondary">{threat.name}</span>
      </div>

      {/* Header */}
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-text-primary mb-2">{threat.name}</h1>
        {threat.mitre.length > 0 && (
          <div className="flex flex-wrap gap-1.5 mb-3">
            {threat.mitre.map(t => (
              <span key={t} className="mitre-tag">{t}</span>
            ))}
          </div>
        )}
        <div className="flex flex-wrap gap-4 text-xs text-text-muted">
          <span className="flex items-center gap-1.5">
            <svg className="w-3.5 h-3.5 text-success" fill="currentColor" viewBox="0 0 20 20">
              <path d="M12.316 3.051a1 1 0 01.633 1.265l-4 12a1 1 0 11-1.898-.632l4-12a1 1 0 011.265-.633z" />
            </svg>
            {threat.queries.length} queries
          </span>
          <span>{totalIOCs} IOCs</span>
          <span>{threat.references.length} references</span>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1 mb-6 border-b border-border">
        {[
          { key: 'queries', label: 'Detection Queries', count: threat.queries.length },
          { key: 'iocs', label: 'IOCs', count: totalIOCs },
          { key: 'references', label: 'References', count: threat.references.length },
        ].map(tab => (
          <button
            key={tab.key}
            onClick={() => setActiveTab(tab.key as typeof activeTab)}
            className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-all -mb-px ${
              activeTab === tab.key
                ? 'border-accent text-accent'
                : 'border-transparent text-text-muted hover:text-text-secondary'
            }`}
          >
            {tab.label}
            <span className="ml-1.5 text-xs opacity-60">({tab.count})</span>
          </button>
        ))}
      </div>

      {/* Tab Content */}
      {activeTab === 'queries' && (
        <div>
          {/* Platform Selector */}
          <div className="flex items-center gap-2 mb-4">
            <span className="text-xs text-text-muted uppercase tracking-wider mr-1">Platform:</span>
            <button className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-accent/15 text-accent border border-accent/25 transition-all">
              <svg className="w-3.5 h-3.5" fill="currentColor" viewBox="0 0 20 20">
                <path d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              Securonix Spotter
            </button>
            <button
              disabled
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-bg-hover text-text-muted border border-border cursor-not-allowed opacity-50"
              title="Splunk queries coming soon"
            >
              <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              Splunk
              <span className="text-[10px] bg-bg-tertiary text-text-muted px-1.5 py-0.5 rounded-full ml-0.5">Coming Soon</span>
            </button>
          </div>

          {threat.queries.length > 0 ? (
            <QuerySection queries={threat.queries} />
          ) : (
            <p className="text-text-muted text-center py-10">No detection queries available</p>
          )}
        </div>
      )}

      {activeTab === 'iocs' && (
        <div className="space-y-4">
          <IOCTable title="IP Addresses" items={threat.iocs.ips} type="ip" />
          <IOCTable title="Domains" items={threat.iocs.domains} type="domain" />
          <IOCTable title="SHA-256 Hashes" items={threat.iocs.hashes.sha256} type="hash" />
          <IOCTable title="SHA-1 Hashes" items={threat.iocs.hashes.sha1} type="hash" />
          <IOCTable title="MD5 Hashes" items={threat.iocs.hashes.md5} type="hash" />
          {totalIOCs === 0 && (
            <p className="text-text-muted text-center py-10">No IOCs available</p>
          )}
        </div>
      )}

      {activeTab === 'references' && (
        <div className="space-y-2">
          {threat.references.length > 0 ? (
            threat.references.map((ref, idx) => (
              <a
                key={idx}
                href={ref}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-3 px-4 py-3 bg-bg-card border border-border rounded-lg hover:border-accent transition-all text-sm text-text-secondary hover:text-text-primary group"
              >
                <svg className="w-4 h-4 text-text-muted group-hover:text-accent flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
                </svg>
                <span className="break-all">{ref}</span>
              </a>
            ))
          ) : (
            <p className="text-text-muted text-center py-10">No references available</p>
          )}
        </div>
      )}
    </div>
  );
}

export default function ThreatViewPage() {
  return (
    <Suspense fallback={
      <div className="p-6 md:p-8 max-w-5xl mx-auto">
        <div className="skeleton h-8 w-1/2 mb-4" />
        <div className="skeleton h-4 w-1/3 mb-8" />
        <div className="skeleton h-40 w-full mb-4" />
        <div className="skeleton h-40 w-full" />
      </div>
    }>
      <ThreatDetailContent />
    </Suspense>
  );
}
