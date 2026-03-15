'use client';

import { useState, useEffect, useMemo } from 'react';
import Link from 'next/link';

interface ThreatSummary {
  id: string;
  name: string;
  stats: {
    queryCount: number;
    ipCount: number;
    domainCount: number;
    hashCount: number;
    referenceCount: number;
    mitreCount: number;
  };
  mitre: string[];
}

const PAGE_SIZE = 60;

export default function ThreatsPage() {
  const [allThreats, setAllThreats] = useState<ThreatSummary[]>([]);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(0);
  const [sortBy, setSortBy] = useState<'name' | 'queries' | 'iocs'>('name');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch('/data/threats-index.json')
      .then(r => r.json())
      .then(data => {
        setAllThreats(data.threats);
        setLoading(false);
      })
      .catch(console.error);
  }, []);

  const filtered = useMemo(() => {
    let result = allThreats;
    
    if (search.trim()) {
      const q = search.toLowerCase();
      result = result.filter(t => t.name.toLowerCase().includes(q));
    }

    result = [...result].sort((a, b) => {
      if (sortBy === 'queries') return b.stats.queryCount - a.stats.queryCount;
      if (sortBy === 'iocs') return (b.stats.ipCount + b.stats.hashCount + b.stats.domainCount) -
        (a.stats.ipCount + a.stats.hashCount + a.stats.domainCount);
      return a.name.localeCompare(b.name);
    });

    return result;
  }, [allThreats, search, sortBy]);

  const paginated = useMemo(() => {
    return filtered.slice(0, (page + 1) * PAGE_SIZE);
  }, [filtered, page]);

  const totalPages = Math.ceil(filtered.length / PAGE_SIZE);

  return (
    <div className="p-6 md:p-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-text-primary mb-1">Threat Groups</h1>
        <p className="text-sm text-text-secondary">
          {loading ? 'Loading...' : `${filtered.length.toLocaleString()} threat groups`}
        </p>
      </div>

      {/* Controls */}
      <div className="flex flex-col md:flex-row gap-3 mb-6">
        <div className="relative flex-1 max-w-lg">
          <svg className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-text-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
          </svg>
          <input
            type="text"
            value={search}
            onChange={e => { setSearch(e.target.value); setPage(0); }}
            placeholder="Filter threat groups..."
            className="search-input w-full pl-10 pr-4 py-2.5 rounded-lg text-sm text-text-primary placeholder:text-text-muted"
          />
        </div>
        <div className="flex gap-2">
          {(['name', 'queries', 'iocs'] as const).map(s => (
            <button
              key={s}
              onClick={() => setSortBy(s)}
              className={`px-3 py-2 rounded-lg text-xs font-medium transition-all ${
                sortBy === s
                  ? 'bg-accent/15 text-accent border border-accent/20'
                  : 'bg-bg-card text-text-secondary border border-border hover:text-text-primary'
              }`}
            >
              {s === 'name' ? 'A-Z' : s === 'queries' ? 'Most Queries' : 'Most IOCs'}
            </button>
          ))}
        </div>
      </div>

      {/* Grid */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {Array.from({ length: 12 }).map((_, i) => (
            <div key={i} className="bg-bg-card rounded-xl p-5 border border-border">
              <div className="skeleton h-5 w-3/4 mb-3" />
              <div className="skeleton h-3 w-1/2 mb-2" />
              <div className="skeleton h-3 w-1/3" />
            </div>
          ))}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {paginated.map((threat, idx) => (
              <Link
                key={threat.id}
                href={`/threats/view/?id=${threat.id}`}
                className="threat-card bg-bg-card rounded-xl p-4 block fade-in-up"
                style={{ animationDelay: `${Math.min(idx * 0.02, 0.5)}s` }}
              >
                <h3 className="font-medium text-text-primary text-sm mb-2 line-clamp-2">{threat.name}</h3>
                <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-text-muted">
                  {threat.stats.queryCount > 0 && (
                    <span className="flex items-center gap-1">
                      <svg className="w-3 h-3 text-success" fill="currentColor" viewBox="0 0 20 20">
                        <path d="M12.316 3.051a1 1 0 01.633 1.265l-4 12a1 1 0 11-1.898-.632l4-12a1 1 0 011.265-.633zM5.707 6.293a1 1 0 010 1.414L3.414 10l2.293 2.293a1 1 0 11-1.414 1.414l-3-3a1 1 0 010-1.414l3-3a1 1 0 011.414 0zm8.586 0a1 1 0 011.414 0l3 3a1 1 0 010 1.414l-3 3a1 1 0 11-1.414-1.414L16.586 10l-2.293-2.293a1 1 0 010-1.414z" />
                      </svg>
                      {threat.stats.queryCount}
                    </span>
                  )}
                  {threat.stats.ipCount > 0 && (
                    <span>{threat.stats.ipCount} IPs</span>
                  )}
                  {threat.stats.hashCount > 0 && (
                    <span>{threat.stats.hashCount} hashes</span>
                  )}
                  {threat.stats.domainCount > 0 && (
                    <span>{threat.stats.domainCount} domains</span>
                  )}
                </div>
              </Link>
            ))}
          </div>

          {/* Load More */}
          {paginated.length < filtered.length && (
            <div className="flex justify-center mt-8">
              <button
                onClick={() => setPage(p => p + 1)}
                className="px-6 py-2.5 bg-bg-card border border-border rounded-lg text-sm text-text-secondary hover:text-text-primary hover:border-accent transition-all"
              >
                Load more ({filtered.length - paginated.length} remaining)
              </button>
            </div>
          )}
        </>
      )}
    </div>
  );
}
