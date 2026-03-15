#!/usr/bin/env node
/**
 * Threat Hunter Portal — Data Pipeline
 * Parses AutonomousThreatSweeper repo into structured JSON
 */

const fs = require('fs');
const path = require('path');

const REPO_DIR = path.resolve(__dirname, '../../AutonomousThreatSweeper');
const OUTPUT_DIR = path.resolve(__dirname, '../public/data/threats');
const INDEX_OUTPUT = path.resolve(__dirname, '../public/data');

// Regex patterns for IOC extraction
const IP_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
const MD5_REGEX = /\b[a-fA-F0-9]{32}\b/g;
const SHA1_REGEX = /\b[a-fA-F0-9]{40}\b/g;
const SHA256_REGEX = /\b[a-fA-F0-9]{64}\b/g;
const DOMAIN_REGEX = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|info|biz|xyz|top|cc|ru|cn|uk|de|fr|it|nl|br|au|ca|in|jp|kr|su|me|co|tv|ly|to|tk|ml|ga|cf|gq|pw|club|online|site|tech|space|pro|dev|app|la|ws|nu|se|fi|no|pl|cz|at|ch|be|hu|lt|lv|ee|is|pt|es|gr|tr|za|ua|kz|uz|by|md|ro|bg|rs|hr|si|sk|ge|am|az|kg|tj|mn)\b/gi;
const MITRE_REGEX = /\bT\d{4}(?:\.\d{3})?\b/g;
const URL_REGEX = /https?:\/\/[^\s"'<>\])+,]+/g;

// Known false-positive domains to exclude
const DOMAIN_EXCLUSIONS = new Set([
  'github.com', 'securonix.com', 'microsoft.com', 'google.com',
  'twitter.com', 'linkedin.com', 'facebook.com', 'youtube.com',
  'virustotal.com', 'example.com', 'localhost.com'
]);

function slugify(name) {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
}

function humanizeName(folderName) {
  return folderName
    .replace(/_/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractIOCs(text) {
  const ips = new Set();
  const domains = new Set();
  const hashes = { md5: new Set(), sha1: new Set(), sha256: new Set() };
  const urls = new Set();

  // Extract IPs
  const ipMatches = text.match(IP_REGEX) || [];
  ipMatches.forEach(ip => {
    // Filter out obviously invalid IPs and version numbers
    const parts = ip.split('.');
    if (parts.every(p => parseInt(p) <= 255) && !ip.startsWith('0.') && !ip.startsWith('127.')) {
      ips.add(ip);
    }
  });

  // Extract hashes (order matters - check longest first)
  const sha256Matches = text.match(SHA256_REGEX) || [];
  sha256Matches.forEach(h => hashes.sha256.add(h.toLowerCase()));

  // Remove SHA256 to avoid false SHA1/MD5 matches
  let cleanedText = text;
  sha256Matches.forEach(h => { cleanedText = cleanedText.replace(h, ''); });

  const sha1Matches = cleanedText.match(SHA1_REGEX) || [];
  sha1Matches.forEach(h => hashes.sha1.add(h.toLowerCase()));

  // Remove SHA1 matches
  sha1Matches.forEach(h => { cleanedText = cleanedText.replace(h, ''); });

  const md5Matches = cleanedText.match(MD5_REGEX) || [];
  md5Matches.forEach(h => hashes.md5.add(h.toLowerCase()));

  // Extract domains
  const domainMatches = text.match(DOMAIN_REGEX) || [];
  domainMatches.forEach(d => {
    const domain = d.toLowerCase();
    // Filter: not an IP, not excluded, and longer than 4 chars
    if (!IP_REGEX.test(domain) && !DOMAIN_EXCLUSIONS.has(domain) && domain.length > 4) {
      domains.add(domain);
    }
    IP_REGEX.lastIndex = 0; // Reset regex
  });

  // Extract URLs
  const urlMatches = text.match(URL_REGEX) || [];
  urlMatches.forEach(u => urls.add(u));

  return {
    ips: [...ips],
    domains: [...domains],
    hashes: {
      md5: [...hashes.md5],
      sha1: [...hashes.sha1],
      sha256: [...hashes.sha256]
    },
    urls: [...urls]
  };
}

function extractMitre(text) {
  const matches = text.match(MITRE_REGEX) || [];
  return [...new Set(matches)];
}

function parseFolder(folderPath, folderName) {
  const files = fs.readdirSync(folderPath);
  
  let queriesText = '';
  let iocsText = '';
  let refsText = '';
  let readmeText = '';

  for (const file of files) {
    const filePath = path.join(folderPath, file);
    const stat = fs.statSync(filePath);
    if (stat.isDirectory()) continue;
    
    // Skip very large files (>5MB)
    if (stat.size > 5 * 1024 * 1024) continue;

    try {
      const content = fs.readFileSync(filePath, 'utf-8');

      if (file.endsWith('SpotterQueries.txt') || file.includes('Spotter') && file.endsWith('.txt')) {
        queriesText = content;
      } else if (file === 'IOCs' || file === 'IOCs.txt') {
        iocsText = content;
      } else if (file === 'References.txt') {
        refsText = content;
      } else if (file === 'README.md' || file.endsWith('.md')) {
        readmeText = content;
      }
    } catch (e) {
      // Skip unreadable files
    }
  }

  // Parse queries (each line is a query)
  const queries = queriesText
    .split('\n')
    .map(q => q.trim())
    .filter(q => q.length > 10);

  // Parse IOCs from both IOCs file and README
  const allIOCText = iocsText + '\n' + readmeText;
  const iocs = extractIOCs(allIOCText);

  // Parse references
  const references = refsText
    .split('\n')
    .map(r => r.trim())
    .filter(r => r.startsWith('http'));

  // Also extract URLs from README as references
  if (readmeText) {
    const readmeUrls = readmeText.match(URL_REGEX) || [];
    readmeUrls.forEach(u => {
      if (!references.includes(u)) references.push(u);
    });
  }

  // Extract MITRE ATT&CK technique IDs from all text
  const allText = queriesText + '\n' + iocsText + '\n' + refsText + '\n' + readmeText;
  const mitre = extractMitre(allText);

  const slug = slugify(folderName);
  const name = humanizeName(folderName);

  return {
    id: slug,
    name,
    folderName,
    queries,
    iocs,
    references,
    mitre,
    stats: {
      queryCount: queries.length,
      ipCount: iocs.ips.length,
      domainCount: iocs.domains.length,
      hashCount: iocs.hashes.md5.length + iocs.hashes.sha1.length + iocs.hashes.sha256.length,
      referenceCount: references.length,
      mitreCount: mitre.length
    }
  };
}

function main() {
  console.log('🔍 Threat Hunter Portal — Data Pipeline');
  console.log('========================================');
  
  // Ensure output directories exist
  fs.mkdirSync(OUTPUT_DIR, { recursive: true });
  fs.mkdirSync(INDEX_OUTPUT, { recursive: true });

  // Get all folders
  const entries = fs.readdirSync(REPO_DIR, { withFileTypes: true });
  const folders = entries.filter(e => 
    e.isDirectory() && 
    !e.name.startsWith('.') && 
    e.name !== 'Extras' &&
    e.name !== 'node_modules'
  );

  console.log(`📂 Found ${folders.length} threat group folders`);

  const allThreats = [];
  const searchIndex = [];
  let processed = 0;
  let errors = 0;

  for (const folder of folders) {
    try {
      const folderPath = path.join(REPO_DIR, folder.name);
      const threat = parseFolder(folderPath, folder.name);
      
      // Write individual JSON
      const outputPath = path.join(OUTPUT_DIR, `${threat.id}.json`);
      fs.writeFileSync(outputPath, JSON.stringify(threat, null, 0)); // Minified for size

      // Add to index (lightweight version for listing)
      allThreats.push({
        id: threat.id,
        name: threat.name,
        folderName: threat.folderName,
        stats: threat.stats,
        mitre: threat.mitre.slice(0, 5) // Limit for index size
      });

      // Add to search index
      searchIndex.push({
        id: threat.id,
        name: threat.name,
        queries: threat.queries.slice(0, 3).map(q => q.substring(0, 200)), // Truncate for search
        ips: threat.iocs.ips.slice(0, 10),
        domains: threat.iocs.domains.slice(0, 10),
        hashes: [
          ...threat.iocs.hashes.md5.slice(0, 5),
          ...threat.iocs.hashes.sha1.slice(0, 5),
          ...threat.iocs.hashes.sha256.slice(0, 5)
        ],
        mitre: threat.mitre
      });

      processed++;
      if (processed % 500 === 0) {
        console.log(`  ✅ Processed ${processed}/${folders.length}...`);
      }
    } catch (e) {
      errors++;
      if (errors <= 5) console.error(`  ❌ Error processing ${folder.name}: ${e.message}`);
    }
  }

  // Sort alphabetically
  allThreats.sort((a, b) => a.name.localeCompare(b.name));
  searchIndex.sort((a, b) => a.name.localeCompare(b.name));

  // Calculate global stats
  const globalStats = {
    totalThreats: allThreats.length,
    totalQueries: allThreats.reduce((sum, t) => sum + t.stats.queryCount, 0),
    totalIPs: allThreats.reduce((sum, t) => sum + t.stats.ipCount, 0),
    totalDomains: allThreats.reduce((sum, t) => sum + t.stats.domainCount, 0),
    totalHashes: allThreats.reduce((sum, t) => sum + t.stats.hashCount, 0),
    totalMitre: new Set(allThreats.flatMap(t => t.mitre)).size,
    totalReferences: allThreats.reduce((sum, t) => sum + t.stats.referenceCount, 0)
  };

  // Write index files
  fs.writeFileSync(
    path.join(INDEX_OUTPUT, 'threats-index.json'),
    JSON.stringify({ stats: globalStats, threats: allThreats })
  );

  // Split search index into chunks of 1000 for performance
  const CHUNK_SIZE = 1000;
  const chunks = [];
  for (let i = 0; i < searchIndex.length; i += CHUNK_SIZE) {
    const chunk = searchIndex.slice(i, i + CHUNK_SIZE);
    const chunkIndex = Math.floor(i / CHUNK_SIZE);
    fs.writeFileSync(
      path.join(INDEX_OUTPUT, `search-index-${chunkIndex}.json`),
      JSON.stringify(chunk)
    );
    chunks.push(chunkIndex);
  }

  // Write search manifest
  fs.writeFileSync(
    path.join(INDEX_OUTPUT, 'search-manifest.json'),
    JSON.stringify({ chunks: chunks.length, chunkSize: CHUNK_SIZE, total: searchIndex.length })
  );

  console.log('');
  console.log('✅ Data pipeline complete!');
  console.log(`   📊 Processed: ${processed} threats (${errors} errors)`);
  console.log(`   📝 Queries: ${globalStats.totalQueries.toLocaleString()}`);
  console.log(`   🌐 IPs: ${globalStats.totalIPs.toLocaleString()}`);
  console.log(`   🔗 Domains: ${globalStats.totalDomains.toLocaleString()}`);
  console.log(`   #️⃣  Hashes: ${globalStats.totalHashes.toLocaleString()}`);
  console.log(`   🎯 MITRE Techniques: ${globalStats.totalMitre}`);
  console.log(`   📚 References: ${globalStats.totalReferences.toLocaleString()}`);
  console.log(`   📦 Search index chunks: ${chunks.length}`);
}

main();
