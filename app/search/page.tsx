'use client';

import { useState, useEffect, useCallback, Suspense } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import Fuse from 'fuse.js';

interface FuseMatch {
  key?: string;
  value?: string;
  indices?: readonly [number, number][];
}

interface FuseResult {
  item: SearchItem;
  score?: number;
  matches?: FuseMatch[];
}

interface SearchItem {
  id: string;
  name: string;
  queries: string[];
  ips: string[];
  domains: string[];
  hashes: string[];
  mitre: string[];
}

function SearchContent() {
  const searchParams = useSearchParams();
  const initialQuery = searchParams.get('q') || '';
  
  const [query, setQuery] = useState(initialQuery);
  const [results, setResults] = useState<FuseResult[]>([]);
  const [searchData, setSearchData] = useState<SearchItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [searching, setSearching] = useState(false);
  const [fuse, setFuse] = useState<Fuse<SearchItem> | null>(null);

  // Load search indices
  useEffect(() => {
    async function loadData() {
      try {
        const manifest = await fetch('/data/search-manifest.json').then(r => r.json());
        const allData: SearchItem[] = [];
        
        for (let i = 0; i < manifest.chunks; i++) {
          const chunk = await fetch(`/data/search-index-${i}.json`).then(r => r.json());
          allData.push(...chunk);
        }

        setSearchData(allData);

        const fuseInstance = new Fuse(allData, {
          keys: [
            { name: 'name', weight: 3 },
            { name: 'ips', weight: 2 },
            { name: 'domains', weight: 2 },
            { name: 'hashes', weight: 2 },
            { name: 'queries', weight: 1 },
            { name: 'mitre', weight: 2 },
          ],
          threshold: 0.3,
          includeMatches: true,
          includeScore: true,
          minMatchCharLength: 2,
        });

        setFuse(fuseInstance);
        setLoading(false);

        // Run initial search if query param exists
        if (initialQuery) {
          const searchResults = fuseInstance.search(initialQuery, { limit: 50 }) as unknown as FuseResult[];
          setResults(searchResults);
        }
      } catch (err) {
        console.error('Failed to load search data:', err);
        setLoading(false);
      }
    }
    loadData();
  }, []);

  const doSearch = useCallback((q: string) => {
    if (!fuse || !q.trim()) {
      setResults([]);
      return;
    }
    setSearching(true);
    const res = fuse.search(q.trim(), { limit: 50 }) as unknown as FuseResult[];
    setResults(res);
    setSearching(false);
  }, [fuse]);

  useEffect(() => {
    const timeout = setTimeout(() => doSearch(query), 200);
    return () => clearTimeout(timeout);
  }, [query, doSearch]);

  return (
    <div className="p-6 md:p-8 max-w-5xl mx-auto">
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-text-primary mb-1">Search</h1>
        <p className="text-sm text-text-secondary">
          Search across {searchData.length.toLocaleString()} threat groups, IOCs, and queries
        </p>
      </div>

      {/* Search input */}
      <div className="relative mb-8">
        <svg className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-text-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
        </svg>
        <input
          type="text"
          value={query}
          onChange={e => setQuery(e.target.value)}
          placeholder="Search threat names, IPs, domains, hashes, MITRE techniques..."
          className="search-input w-full pl-12 pr-4 py-3.5 rounded-xl text-sm text-text-primary placeholder:text-text-muted"
          autoFocus
        />
        {query && (
          <button
            onClick={() => setQuery('')}
            className="absolute right-4 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-primary"
          >
            <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        )}
      </div>

      {/* Loading */}
      {loading && (
        <div className="text-center py-20">
          <div className="inline-flex items-center gap-3 text-text-muted">
            <svg className="animate-spin w-5 h-5" fill="none" viewBox="0 0 24 24">
              <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
              <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
            </svg>
            Loading search index...
          </div>
        </div>
      )}

      {/* Results */}
      {!loading && query && results.length === 0 && (
        <div className="text-center py-20">
          <p className="text-text-muted text-lg mb-2">No results found</p>
          <p className="text-text-muted text-sm">Try a different search term</p>
        </div>
      )}

      {!loading && query && results.length > 0 && (
        <div>
          <p className="text-xs text-text-muted mb-4">{results.length} results found</p>
          <div className="space-y-3">
            {results.map((result) => (
              <Link
                key={result.item.id}
                href={`/threats/view/?id=${result.item.id}`}
                className="block bg-bg-card border border-border rounded-xl p-4 hover:border-accent transition-all"
              >
                <div className="flex items-start justify-between mb-2">
                  <h3 className="font-medium text-text-primary text-sm">{result.item.name}</h3>
                  {result.score !== undefined && (
                    <span className="text-[10px] text-text-muted bg-bg-hover px-2 py-0.5 rounded-full flex-shrink-0 ml-2">
                      {Math.round((1 - result.score) * 100)}% match
                    </span>
                  )}
                </div>

                {/* Matched fields */}
                {result.matches && result.matches.length > 0 && (
                  <div className="space-y-1">
                    {result.matches.slice(0, 3).map((match: FuseMatch, idx: number) => (
                      <div key={idx} className="text-xs text-text-muted">
                        <span className="text-text-secondary font-medium capitalize">{match.key}: </span>
                        <span className="font-mono text-text-muted">
                          {match.value && match.value.length > 100 
                            ? match.value.substring(0, 100) + '...' 
                            : match.value}
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                {/* Tags */}
                <div className="flex flex-wrap gap-2 mt-2 text-xs text-text-muted">
                  {result.item.ips.length > 0 && (
                    <span className="flex items-center gap-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-danger" />
                      {result.item.ips.length} IPs
                    </span>
                  )}
                  {result.item.domains.length > 0 && (
                    <span className="flex items-center gap-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-warning" />
                      {result.item.domains.length} domains
                    </span>
                  )}
                  {result.item.hashes.length > 0 && (
                    <span className="flex items-center gap-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-accent" />
                      {result.item.hashes.length} hashes
                    </span>
                  )}
                  {result.item.mitre.length > 0 && (
                    <div className="flex gap-1">
                      {result.item.mitre.slice(0, 3).map((t: string) => (
                        <span key={t} className="mitre-tag">{t}</span>
                      ))}
                    </div>
                  )}
                </div>
              </Link>
            ))}
          </div>
        </div>
      )}

      {/* Empty state */}
      {!loading && !query && (
        <div className="text-center py-20">
          <svg className="w-16 h-16 text-text-muted mx-auto mb-4 opacity-30" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
          </svg>
          <p className="text-text-muted text-sm">Start typing to search across all threat intelligence data</p>
          <div className="flex flex-wrap justify-center gap-2 mt-4">
            {['APT29', 'Cobalt Strike', 'Ransomware', 'Emotet', 'LockBit'].map(term => (
              <button
                key={term}
                onClick={() => setQuery(term)}
                className="px-3 py-1.5 bg-bg-card border border-border rounded-lg text-xs text-text-secondary hover:text-accent hover:border-accent transition-all"
              >
                {term}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default function SearchPage() {
  return (
    <Suspense fallback={
      <div className="p-6 md:p-8 max-w-5xl mx-auto">
        <div className="skeleton h-8 w-32 mb-4" />
        <div className="skeleton h-12 w-full mb-8" />
        <div className="skeleton h-40 w-full" />
      </div>
    }>
      <SearchContent />
    </Suspense>
  );
}
