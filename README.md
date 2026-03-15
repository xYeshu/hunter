# Threat Hunter Portal

Modern threat hunting knowledge portal built from [Securonix AutonomousThreatSweeper](https://github.com/Securonix/AutonomousThreatSweeper) data.

## Quick Start

```bash
# Install dependencies
npm install

# Parse threat data (only needed once, or when source repo updates)
node scripts/parse-threats.js

# Run dev server
npm run dev
```

## Deploy to Cloudflare Pages

### Option 1: Git Integration (Recommended)

1. Push this repo to GitHub/GitLab
2. Go to [Cloudflare Pages Dashboard](https://dash.cloudflare.com/?to=/:account/pages)
3. Create a new project → Connect to Git
4. Configure:
   - **Build command:** `npm run build`
   - **Build output directory:** `out`
   - **Node.js version:** `18` (or later)
5. Deploy

### Option 2: Direct Upload

```bash
# Build static site
npm run build

# Install Wrangler CLI
npm install -g wrangler

# Deploy
wrangler pages deploy out --project-name=threat-hunter-portal
```

> **Note:** The `public/data/` directory contains ~5,877 JSON files. Ensure your Cloudflare Pages plan supports the file count.

## Project Structure

```
threat-hunter-portal/
├── app/                    # Next.js App Router pages
│   ├── page.tsx           # Dashboard home
│   ├── threats/
│   │   ├── page.tsx       # Threat groups listing
│   │   └── view/page.tsx  # Threat detail (query param: ?id=slug)
│   ├── search/page.tsx    # Full-text search (Fuse.js)
│   └── components/
│       └── Sidebar.tsx    # Navigation sidebar
├── scripts/
│   └── parse-threats.js   # Data pipeline parser
├── public/data/            # Generated JSON data
│   ├── threats-index.json # All threats index + stats
│   ├── search-index-*.json # Chunked search indices
│   └── threats/           # Individual threat JSON files
└── out/                   # Static export output
```

## Tech Stack

- **Next.js 16** with static export
- **TailwindCSS v4** dark theme
- **Fuse.js** for client-side search
- **TypeScript**
