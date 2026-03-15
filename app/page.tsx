'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';

interface GlobalStats {
  totalThreats: number;
  totalQueries: number;
  totalIPs: number;
  totalDomains: number;
  totalHashes: number;
  totalMitre: number;
  totalReferences: number;
}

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

function StatCard({ label, value, icon, color }: { label: string; value: string; icon: React.ReactNode; color: string }) {
  return (
    <div className={`bg-bg-card border border-border rounded-xl p-5 hover:border-border-light transition-all duration-300 glow-blue`}>
      <div className="flex items-center justify-between mb-3">
        <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${color}`}>
          {icon}
        </div>
      </div>
      <p className="text-2xl font-bold text-text-primary tracking-tight">{value}</p>
      <p className="text-xs text-text-muted mt-1 uppercase tracking-wider">{label}</p>
    </div>
  );
}

export default function HomePage() {
  const [stats, setStats] = useState<GlobalStats | null>(null);
  const [recentThreats, setRecentThreats] = useState<ThreatSummary[]>([]);
  const [searchQuery, setSearchQuery] = useState('');
  const router = useRouter();

  useEffect(() => {
    fetch('/data/threats-index.json')
      .then(r => r.json())
      .then(data => {
        setStats(data.stats);
        // Get a sampling of threats with most IOCs for "Featured"
        const sorted = [...data.threats]
          .sort((a: ThreatSummary, b: ThreatSummary) =>
            (b.stats.hashCount + b.stats.ipCount) - (a.stats.hashCount + a.stats.ipCount)
          )
          .slice(0, 12);
        setRecentThreats(sorted);
      })
      .catch(console.error);
  }, []);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (searchQuery.trim()) {
      router.push(`/search/?q=${encodeURIComponent(searchQuery.trim())}`);
    }
  };

  const formatNumber = (n: number) => {
    if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + 'M';
    if (n >= 1_000) return (n / 1_000).toFixed(1) + 'K';
    return n.toString();
  };

  return (
    <div className="p-6 md:p-8 max-w-7xl mx-auto">
      {/* Hero Section */}
      <div className="mb-10 fade-in-up">
        <div className="flex items-center gap-2 mb-4">
          <div className="w-2 h-2 rounded-full bg-success pulse-dot" />
          <span className="text-xs text-text-muted uppercase tracking-widest">Live Threat Intelligence</span>
        </div>
        <h1 className="text-3xl md:text-4xl font-bold text-text-primary mb-2 tracking-tight">
          Threat Hunter <span className="text-accent">Portal</span>
        </h1>
        <p className="text-text-secondary text-sm md:text-base max-w-2xl">
          Browse {stats?.totalThreats?.toLocaleString() || '...'} threat groups with detection queries, IOCs, 
          and actionable intelligence from Securonix Autonomous Threat Sweeper.
        </p>
      </div>

      {/* Search Bar */}
      <form onSubmit={handleSearch} className="mb-10 fade-in-up" style={{ animationDelay: '0.1s' }}>
        <div className="relative max-w-2xl">
          <svg className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-text-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
          </svg>
          <input
            type="text"
            value={searchQuery}
            onChange={e => setSearchQuery(e.target.value)}
            placeholder="Search threats, IOCs, queries... (e.g., APT29, 192.168.1.1, Cobalt Strike)"
            className="search-input w-full pl-12 pr-4 py-3.5 rounded-xl text-sm text-text-primary placeholder:text-text-muted"
          />
          <button
            type="submit"
            className="absolute right-2 top-1/2 -translate-y-1/2 px-4 py-1.5 bg-accent hover:bg-accent-hover text-white text-sm rounded-lg transition-colors"
          >
            Search
          </button>
        </div>
      </form>

      {/* Stats Grid */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-10 fade-in-up" style={{ animationDelay: '0.2s' }}>
          <StatCard
            label="Threat Groups"
            value={formatNumber(stats.totalThreats)}
            color="bg-accent/15 text-accent"
            icon={
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-2.5L13.732 4c-.77-.833-1.964-.833-2.732 0L4.082 16.5c-.77.833.192 2.5 1.732 2.5z" />
              </svg>
            }
          />
          <StatCard
            label="Detection Queries"
            value={formatNumber(stats.totalQueries)}
            color="bg-success/15 text-success"
            icon={
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4" />
              </svg>
            }
          />
          <StatCard
            label="Unique IOCs"
            value={formatNumber(stats.totalIPs + stats.totalDomains + stats.totalHashes)}
            color="bg-warning/15 text-warning"
            icon={
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M4 7v10c0 2.21 3.582 4 8 4s8-1.79 8-4V7M4 7c0 2.21 3.582 4 8 4s8-1.79 8-4M4 7c0-2.21 3.582-4 8-4s8 1.79 8 4" />
              </svg>
            }
          />
          <StatCard
            label="References"
            value={formatNumber(stats.totalReferences)}
            color="bg-info/15 text-info"
            icon={
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1" />
              </svg>
            }
          />
        </div>
      )}

      {/* IOC Breakdown */}
      {stats && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-10 fade-in-up" style={{ animationDelay: '0.3s' }}>
          <div className="bg-bg-card border border-border rounded-xl p-5">
            <div className="flex items-center gap-2 mb-3">
              <div className="w-2 h-2 rounded-full bg-danger" />
              <span className="text-xs text-text-muted uppercase tracking-wider">IP Addresses</span>
            </div>
            <p className="text-xl font-bold text-text-primary">{stats.totalIPs.toLocaleString()}</p>
          </div>
          <div className="bg-bg-card border border-border rounded-xl p-5">
            <div className="flex items-center gap-2 mb-3">
              <div className="w-2 h-2 rounded-full bg-warning" />
              <span className="text-xs text-text-muted uppercase tracking-wider">Domains</span>
            </div>
            <p className="text-xl font-bold text-text-primary">{stats.totalDomains.toLocaleString()}</p>
          </div>
          <div className="bg-bg-card border border-border rounded-xl p-5">
            <div className="flex items-center gap-2 mb-3">
              <div className="w-2 h-2 rounded-full bg-accent" />
              <span className="text-xs text-text-muted uppercase tracking-wider">File Hashes</span>
            </div>
            <p className="text-xl font-bold text-text-primary">{stats.totalHashes.toLocaleString()}</p>
          </div>
        </div>
      )}

      {/* Featured Threats */}
      <div className="fade-in-up" style={{ animationDelay: '0.4s' }}>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-text-primary">Featured Threat Groups</h2>
          <Link href="/threats/" className="text-sm text-accent hover:text-accent-hover transition-colors">
            View all →
          </Link>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {recentThreats.map((threat) => (
            <Link
              key={threat.id}
              href={`/threats/view/?id=${threat.id}`}
              className="threat-card bg-bg-card rounded-xl p-5 block"
            >
              <h3 className="font-semibold text-text-primary text-sm mb-3 line-clamp-2">{threat.name}</h3>
              <div className="flex flex-wrap gap-3 text-xs text-text-muted">
                {threat.stats.queryCount > 0 && (
                  <span className="flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-success" />
                    {threat.stats.queryCount} queries
                  </span>
                )}
                {threat.stats.ipCount > 0 && (
                  <span className="flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-danger" />
                    {threat.stats.ipCount} IPs
                  </span>
                )}
                {threat.stats.hashCount > 0 && (
                  <span className="flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-accent" />
                    {threat.stats.hashCount} hashes
                  </span>
                )}
              </div>
              {threat.mitre.length > 0 && (
                <div className="flex flex-wrap gap-1.5 mt-3">
                  {threat.mitre.slice(0, 3).map(t => (
                    <span key={t} className="mitre-tag">{t}</span>
                  ))}
                </div>
              )}
            </Link>
          ))}
        </div>
      </div>
    </div>
  );
}
