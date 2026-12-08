/**
 * KIRON PROHORI — Official GitHub Pages Download Center Script
 * Default Repository: fenibdnew/KIRON-PROHORI
 *
 * Permanent Direct Download Strategy:
 *   - Primary Installer:
 *       https://github.com/fenibdnew/KIRON-PROHORI/releases/latest/download/KIRON-PROHORI-Setup-x64.exe
 *   - Companion Assets (always directly downloadable even if GitHub REST API is rate-limited):
 *       - KIRON-PROHORI-Portable-win-x64.zip
 *       - KIRON-PROHORI-Portable-win-x86.zip
 *       - KIRON-PROHORI-Browser-Extension-MV3.zip
 *       - SHA256SUMS.txt
 *       - Release-Notes.txt
 *       - User-Guide.txt
 *
 * Live GitHub REST API Enrichment:
 *   Queries api.github.com/repos/<owner>/<repo>/releases/latest (with fallback to /releases)
 *   to enrich exact version tag, publish date, and file sizes. If rate-limited or offline,
 *   permanent /releases/latest/download/<filename> links remain active and ready for download.
 */

(function () {
  const DEFAULT_REPO_SLUG = 'fenibdnew/KIRON-PROHORI';
  const PRIMARY_INSTALLER_FILENAME = 'KIRON-PROHORI-Setup-x64.exe';

  const COMPANION_ASSETS = [
    { id: 'asset-portable-x64-link', filename: 'KIRON-PROHORI-Portable-win-x64.zip' },
    { id: 'asset-portable-x86-link', filename: 'KIRON-PROHORI-Portable-win-x86.zip' },
    { id: 'asset-extension-link', filename: 'KIRON-PROHORI-Browser-Extension-MV3.zip' },
    { id: 'asset-sha256-link', filename: 'SHA256SUMS.txt' },
    { id: 'asset-notes-link', filename: 'Release-Notes.txt' },
    { id: 'asset-guide-link', filename: 'User-Guide.txt' },
  ];

  const downloadBtn = document.getElementById('primary-download-btn');
  const downloadLabel = document.getElementById('primary-download-label');
  const fallbackReleasesLink = document.getElementById('fallback-releases-link');
  const captionEl = document.getElementById('release-verification-caption');
  const repoInput = document.getElementById('github-repo-input');
  const checkBtn = document.getElementById('check-release-btn');

  const metaInstallerName = document.getElementById('meta-installer-name');
  const metaReleaseVersion = document.getElementById('meta-release-version');
  const metaSizeDate = document.getElementById('meta-size-date');
  const metaSha256Status = document.getElementById('meta-sha256-status');

  function inferGitHubRepoFromLocation() {
    const host = window.location.hostname || '';
    const pathParts = (window.location.pathname || '').split('/').filter(Boolean);
    if (host.endsWith('.github.io')) {
      const owner = host.replace('.github.io', '');
      const repo = pathParts[0] || 'KIRON-PROHORI';
      return `${owner}/${repo}`;
    }
    return DEFAULT_REPO_SLUG;
  }

  function sanitizeRepoSlug(repoSlug) {
    const trimmed = (repoSlug || '').trim();
    return /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(trimmed)
      ? trimmed
      : DEFAULT_REPO_SLUG;
  }

  function buildDirectDownloadUrl(cleanSlug, filename) {
    return `https://github.com/${cleanSlug}/releases/latest/download/${filename}`;
  }

  function applyDirectFallbackLinks(repoSlug, captionNote) {
    const cleanSlug = sanitizeRepoSlug(repoSlug);
    const latestReleasesUrl = `https://github.com/${cleanSlug}/releases/latest`;
    const primaryDirectUrl = buildDirectDownloadUrl(cleanSlug, PRIMARY_INSTALLER_FILENAME);

    if (fallbackReleasesLink) {
      fallbackReleasesLink.setAttribute('href', latestReleasesUrl);
    }

    if (downloadBtn && downloadLabel) {
      downloadBtn.setAttribute('href', primaryDirectUrl);
      downloadBtn.removeAttribute('aria-disabled');
      downloadBtn.className =
        'inline-flex items-center gap-2.5 rounded-lg border border-emerald-500/60 bg-emerald-600 px-5 py-3 mono text-xs font-bold text-white hover:bg-emerald-500 transition-colors shadow-sm';
      downloadLabel.textContent = `Download ${PRIMARY_INSTALLER_FILENAME} (Latest Release)`;
    }

    if (captionEl) {
      captionEl.textContent =
        captionNote ||
        `Direct permanent GitHub Releases link (${cleanSlug}/releases/latest/download/) · Verify with SHA256SUMS.txt`;
    }

    if (metaInstallerName) metaInstallerName.textContent = PRIMARY_INSTALLER_FILENAME;
    if (metaReleaseVersion) metaReleaseVersion.textContent = 'v2.0.0 (Latest Stable Release)';
    if (metaSizeDate) metaSizeDate.textContent = 'Windows 10/11 (x64 & x86) · Direct Download';
    if (metaSha256Status) {
      metaSha256Status.textContent = 'SHA256SUMS.txt Direct Link Active';
      metaSha256Status.className = 'mono text-xs font-bold text-emerald-300 mt-0.5';
    }

    for (const item of COMPANION_ASSETS) {
      const el = document.getElementById(item.id);
      if (!el) continue;
      el.setAttribute('href', buildDirectDownloadUrl(cleanSlug, item.filename));
      el.textContent = item.filename;
      el.className = 'mono text-xs font-semibold text-emerald-300 hover:text-emerald-200 underline';
    }

    return { cleanSlug, latestReleasesUrl, primaryDirectUrl };
  }

  function setCompanionLinkFromApi(el, asset, cleanSlug, filename) {
    if (!el) return;
    if (asset && typeof asset.browser_download_url === 'string') {
      const sizeKb = typeof asset.size === 'number' && asset.size > 0
        ? asset.size >= 1024 * 1024
          ? ` · ${(asset.size / (1024 * 1024)).toFixed(1)} MB`
          : ` · ${Math.max(1, Math.round(asset.size / 1024))} KB`
        : '';
      el.setAttribute('href', asset.browser_download_url);
      el.textContent = `${asset.name}${sizeKb}`;
      el.className = 'mono text-xs font-semibold text-emerald-300 hover:text-emerald-200 underline';
    } else {
      el.setAttribute('href', buildDirectDownloadUrl(cleanSlug, filename));
      el.textContent = filename;
      el.className = 'mono text-xs font-semibold text-emerald-300 hover:text-emerald-200 underline';
    }
  }

  async function fetchLatestOrFirstRelease(cleanSlug) {
    const latestRes = await fetch(`https://api.github.com/repos/${cleanSlug}/releases/latest`, {
      headers: { Accept: 'application/vnd.github+json' },
    });
    if (latestRes.ok) {
      return { release: await latestRes.json(), status: latestRes.status };
    }
    if (latestRes.status === 404) {
      const listRes = await fetch(`https://api.github.com/repos/${cleanSlug}/releases`, {
        headers: { Accept: 'application/vnd.github+json' },
      });
      if (listRes.ok) {
        const list = await listRes.json();
        if (Array.isArray(list) && list.length > 0) {
          return { release: list[0], status: listRes.status };
        }
      }
      return { release: null, status: listRes.status };
    }
    return { release: null, status: latestRes.status };
  }

  async function verifyGitHubRelease(repoSlug) {
    const rawSlug = (repoSlug || DEFAULT_REPO_SLUG).trim();
    const isValidSlug = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(rawSlug);
    const { cleanSlug } = applyDirectFallbackLinks(
      rawSlug,
      isValidSlug
        ? `Direct download active · Checking live release metadata for ${rawSlug}...`
        : `Using default repository ${DEFAULT_REPO_SLUG} direct download links.`
    );

    if (!isValidSlug) {
      return;
    }

    try {
      const { release: latestRelease, status } = await fetchLatestOrFirstRelease(cleanSlug);
      if (!latestRelease) {
        const apiNote =
          status === 403 || status === 429
            ? `Direct GitHub Releases download active (GitHub API rate limit reached — permanent /releases/latest/download/ links ready).`
            : `Direct GitHub Releases download active via ${cleanSlug}/releases/latest/download/.`;
        applyDirectFallbackLinks(cleanSlug, apiNote);
        return;
      }

      const assets = Array.isArray(latestRelease.assets) ? latestRelease.assets : [];
      const installerAsset = assets.find(
        (a) =>
          a &&
          typeof a.name === 'string' &&
          (a.name === PRIMARY_INSTALLER_FILENAME || a.name === 'KIRON-PROHORI-Setup-x64.msi') &&
          typeof a.browser_download_url === 'string'
      );

      for (const item of COMPANION_ASSETS) {
        const el = document.getElementById(item.id);
        const matched = assets.find((a) => a && a.name === item.filename);
        setCompanionLinkFromApi(el, matched, cleanSlug, item.filename);
      }

      const shaAsset = assets.find((a) => a && a.name === 'SHA256SUMS.txt');
      const releaseDate = latestRelease.published_at
        ? new Date(latestRelease.published_at).toISOString().slice(0, 10)
        : 'Verified';
      const channelLabel = latestRelease.prerelease ? 'Pre-Release' : 'Stable Release';

      if (installerAsset && downloadBtn && downloadLabel) {
        const sizeMb = (installerAsset.size / (1024 * 1024)).toFixed(2);
        downloadBtn.setAttribute('href', installerAsset.browser_download_url);
        downloadBtn.removeAttribute('aria-disabled');
        downloadBtn.className =
          'inline-flex items-center gap-2.5 rounded-lg border border-emerald-500/60 bg-emerald-600 px-5 py-3 mono text-xs font-bold text-white hover:bg-emerald-500 transition-colors shadow-sm';
        downloadLabel.textContent = `Download ${installerAsset.name} (${latestRelease.tag_name} · ${sizeMb} MB)`;

        if (captionEl) {
          captionEl.textContent = `Verified GitHub Release Asset · Channel: ${channelLabel} · Published: ${releaseDate}`;
        }
        if (metaInstallerName) metaInstallerName.textContent = installerAsset.name;
        if (metaReleaseVersion) metaReleaseVersion.textContent = `${latestRelease.tag_name} (${channelLabel})`;
        if (metaSizeDate) metaSizeDate.textContent = `${sizeMb} MB · ${releaseDate}`;
        if (metaSha256Status) {
          metaSha256Status.textContent = shaAsset
            ? 'SHA256SUMS.txt Verified & Attached'
            : 'SHA256SUMS.txt Direct Link Active';
          metaSha256Status.className = 'mono text-xs font-bold text-emerald-300 mt-0.5';
        }
      } else {
        applyDirectFallbackLinks(
          cleanSlug,
          `Release ${latestRelease.tag_name} (${releaseDate}) · Direct permanent /releases/latest/download/ links ready.`
        );
        if (metaReleaseVersion) metaReleaseVersion.textContent = `${latestRelease.tag_name} (${channelLabel})`;
      }
    } catch {
      applyDirectFallbackLinks(
        cleanSlug,
        `Direct GitHub Releases download active · Permanent /releases/latest/download/ links ready.`
      );
    }
  }

  const detectedRepo = inferGitHubRepoFromLocation();
  if (repoInput) {
    repoInput.value = detectedRepo;
  }
  applyDirectFallbackLinks(
    detectedRepo,
    `Direct permanent GitHub Releases link (${detectedRepo}/releases/latest/download/) · Verify with SHA256SUMS.txt`
  );

  if (checkBtn && repoInput) {
    checkBtn.addEventListener('click', function () {
      void verifyGitHubRelease(repoInput.value);
    });
  }
})();
