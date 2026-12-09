/**
 * @license
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 ARIFUZZAMAN (Kiron)
 *
 * KIRON PROHORI — Zero-Server Public QR Certificate Verifier (#verify?p=...&s=...)
 * Strictly client-side WebCrypto (HMAC-SHA256 integrity check + PBKDF2/AES-256-GCM Owner PIN unlock).
 * Security: Never uses innerHTML on untrusted payload fields; all rendered text uses .textContent.
 */
(function () {
  'use strict';

  var INTEGRITY_DOMAIN_SEED =
    'KIRON-PROHORI::DIGITAL-MAGIC-CERTIFICATE::INTEGRITY-V1::fenibdnew/KIRON-PROHORI';
  var SIGNATURE_MESSAGE_PREFIX = 'KP-CERT-V1|';
  var PIN_DERIVATION_SUFFIX = '|KP-CERT-PRIV-V1';
  var PBKDF2_ITERATIONS = 100000;
  var SALT_BYTES = 16;
  var NONCE_BYTES = 12;

  var MILESTONE_BADGES = {
    day1: 'Day 1 Initiated',
    d7: '7-Day Sentinel',
    d30: '30-Day Guardian',
    d90: '90-Day Shield Master',
    y1: '1-Year Cyber Legend',
  };

  var encoder = new TextEncoder();
  var decoder = new TextDecoder();
  var currentVerifiedPayload = null;

  function base64UrlEncode(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function base64UrlDecode(b64Url) {
    var s = String(b64Url).replace(/-/g, '+').replace(/_/g, '/');
    var mod = s.length % 4;
    if (mod === 2) s += '==';
    else if (mod === 3) s += '=';
    else if (mod !== 0) throw new Error('Invalid Base64Url length');
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function constantTimeEquals(a, b) {
    if (a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
  }

  function isValidPin(pin) {
    return /^\d{4,6}$/.test(String(pin || '').trim());
  }

  async function computeIntegritySignature(payloadBase64Url) {
    var keyDigest = await crypto.subtle.digest(
      'SHA-256',
      encoder.encode(INTEGRITY_DOMAIN_SEED),
    );
    var hmacKey = await crypto.subtle.importKey(
      'raw',
      keyDigest,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    var mac = await crypto.subtle.sign(
      'HMAC',
      hmacKey,
      encoder.encode(SIGNATURE_MESSAGE_PREFIX + payloadBase64Url),
    );
    return base64UrlEncode(new Uint8Array(mac));
  }

  async function verifyCertificateParams(payloadB64Url, sigB64Url) {
    var p = String(payloadB64Url || '').trim();
    var s = String(sigB64Url || '').trim();
    if (
      !p ||
      !s ||
      p.length > 8192 ||
      s.length > 256 ||
      !/^[A-Za-z0-9_-]+$/.test(p) ||
      !/^[A-Za-z0-9_-]+$/.test(s)
    ) {
      return {
        isValid: false,
        message: 'INVALID / TAMPERED CERTIFICATE — Missing or malformed parameters.',
        payload: null,
      };
    }

    try {
      var expectedSig = await computeIntegritySignature(p);
      if (!constantTimeEquals(expectedSig, s)) {
        return {
          isValid: false,
          message: 'INVALID / TAMPERED CERTIFICATE — Cryptographic signature verification failed.',
          payload: null,
        };
      }

      var jsonBytes = base64UrlDecode(p);
      var payload = JSON.parse(decoder.decode(jsonBytes));
      if (!payload || payload.v !== 1 || !payload.lic || !payload.pv) {
        return {
          isValid: false,
          message: 'INVALID / TAMPERED CERTIFICATE — Certificate payload is corrupted.',
          payload: null,
        };
      }

      return {
        isValid: true,
        message: 'VERIFIED AUTHENTIC — KIRON PROHORI Digital Protection Certificate',
        payload: payload,
      };
    } catch (_err) {
      return {
        isValid: false,
        message: 'INVALID / TAMPERED CERTIFICATE — Unable to decode signed payload.',
        payload: null,
      };
    }
  }

  async function unlockPrivateVault(vault, ownerPin) {
    if (!vault || !isValidPin(ownerPin)) return null;
    try {
      var salt = base64UrlDecode(vault.s);
      var nonce = base64UrlDecode(vault.n);
      var combined = base64UrlDecode(vault.c);
      if (salt.length !== SALT_BYTES || nonce.length !== NONCE_BYTES || combined.length <= 16) {
        return null;
      }

      var baseKey = await crypto.subtle.importKey(
        'raw',
        encoder.encode(String(ownerPin).trim() + PIN_DERIVATION_SUFFIX),
        'PBKDF2',
        false,
        ['deriveKey'],
      );
      var aesKey = await crypto.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: salt,
          iterations: PBKDF2_ITERATIONS,
          hash: 'SHA-256',
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt'],
      );

      var plainBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonce, tagLength: 128 },
        aesKey,
        combined,
      );
      var secrets = JSON.parse(decoder.decode(new Uint8Array(plainBuf)));
      if (!secrets || typeof secrets.m !== 'string' || typeof secrets.a !== 'string' || typeof secrets.h !== 'string') {
        return null;
      }
      return secrets;
    } catch (_err) {
      return null;
    }
  }

  function extractParams(rawInput) {
    var str = String(rawInput || '').trim();
    if (!str || str.length > 10000) return null;
    var qIdx = str.indexOf('?');
    var query = qIdx >= 0 ? str.slice(qIdx + 1) : str;
    var params = new URLSearchParams(query);
    var p = params.get('p');
    var s = params.get('s');
    if (!p && !s) return null;
    return { p: p || '', s: s || '' };
  }

  function setText(id, value) {
    var el = document.getElementById(id);
    if (el) el.textContent = value;
  }

  function showEl(id, visible) {
    var el = document.getElementById(id);
    if (el) el.style.display = visible ? '' : 'none';
  }

  async function renderVerificationFromPair(p, s) {
    currentVerifiedPayload = null;
    showEl('verify-private-unlocked-box', false);
    setText('verify-pin-feedback', '');
    var pinInput = document.getElementById('verify-owner-pin-input');
    if (pinInput) pinInput.value = '';

    var result = await verifyCertificateParams(p, s);
    showEl('verify-empty-state', false);

    if (!result.isValid || !result.payload) {
      showEl('verify-valid-card', false);
      showEl('verify-invalid-card', true);
      setText('verify-invalid-reason', result.message);
      return;
    }

    var cert = result.payload;
    currentVerifiedPayload = cert;
    showEl('verify-invalid-card', false);
    showEl('verify-valid-card', true);

    setText('verify-holder-name', String(cert.n || 'Protected Owner'));
    setText('verify-holder-country', String(cert.co || 'Global') + ' · Free Forever (MIT)');
    setText('verify-license-id', String(cert.lic || '—'));
    setText(
      'verify-install-date',
      String(cert.ins || '—').replace('T', ' ').replace('Z', ' UTC'),
    );
    setText('verify-masked-mobile', String(cert.mm || '***'));
    setText('verify-masked-machine', String(cert.mh || 'KP-MCH-****'));
    setText(
      'verify-streak-breakdown',
      Number(cert.sy || 0) +
        'y · ' +
        Number(cert.smo || 0) +
        'm · ' +
        Number(cert.sw || 0) +
        'w · ' +
        Number(cert.sd || 0) +
        'd',
    );
    setText(
      'verify-checkpoints-count',
      String(Number(cert.cp || 0)) + ' Daily Checkpoints (' + String(Number(cert.td || 0)) + ' total days)',
    );

    var badgesContainer = document.getElementById('verify-badges-list');
    if (badgesContainer) {
      while (badgesContainer.firstChild) {
        badgesContainer.removeChild(badgesContainer.firstChild);
      }
      var ids = Array.isArray(cert.b) ? cert.b : [];
      if (ids.length === 0) {
        var emptySpan = document.createElement('span');
        emptySpan.className = 'verify-badge-chip';
        emptySpan.textContent = 'Day 1 Initiated';
        badgesContainer.appendChild(emptySpan);
      } else {
        for (var i = 0; i < ids.length; i++) {
          var badgeTitle = MILESTONE_BADGES[String(ids[i]).toLowerCase()];
          if (!badgeTitle) continue;
          var chip = document.createElement('span');
          chip.className = 'verify-badge-chip';
          chip.textContent = badgeTitle;
          badgesContainer.appendChild(chip);
        }
      }
    }
  }

  async function handleHashRoute() {
    var hash = window.location.hash || '';
    if (!hash.toLowerCase().startsWith('#verify')) return;

    var section = document.getElementById('verify');
    if (section) {
      section.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    var pair = extractParams(hash);
    if (pair) {
      await renderVerificationFromPair(pair.p, pair.s);
    } else {
      showEl('verify-valid-card', false);
      showEl('verify-invalid-card', false);
      showEl('verify-empty-state', true);
    }
  }

  function wireVerifierUi() {
    var manualForm = document.getElementById('verify-manual-form');
    if (manualForm) {
      manualForm.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        var inputEl = document.getElementById('verify-url-input');
        var raw = inputEl ? inputEl.value : '';
        var pair = extractParams(raw);
        if (!pair) {
          showEl('verify-valid-card', false);
          showEl('verify-empty-state', false);
          showEl('verify-invalid-card', true);
          setText(
            'verify-invalid-reason',
            'INVALID / TAMPERED CERTIFICATE — Paste a complete #verify?p=...&s=... URL.',
          );
          return;
        }
        await renderVerificationFromPair(pair.p, pair.s);
      });
    }

    var unlockForm = document.getElementById('verify-pin-form');
    if (unlockForm) {
      unlockForm.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        if (!currentVerifiedPayload || !currentVerifiedPayload.pv) return;
        var pinInput = document.getElementById('verify-owner-pin-input');
        var pin = pinInput ? pinInput.value.trim() : '';
        if (!isValidPin(pin)) {
          showEl('verify-private-unlocked-box', false);
          setText('verify-pin-feedback', 'Enter the exact 4 to 6 digit Owner Privacy PIN.');
          return;
        }

        var unlocked = await unlockPrivateVault(currentVerifiedPayload.pv, pin);
        if (!unlocked) {
          showEl('verify-private-unlocked-box', false);
          setText('verify-pin-feedback', 'Incorrect Owner PIN — Private fields remain AES-256-GCM locked.');
          return;
        }

        setText('verify-pin-feedback', 'Unlocked locally in your browser (zero network traffic).');
        setText('verify-unlocked-mobile', unlocked.m);
        setText('verify-unlocked-address', unlocked.a);
        setText('verify-unlocked-machine', unlocked.h);
        showEl('verify-private-unlocked-box', true);
      });
    }

    window.addEventListener('hashchange', handleHashRoute);
    handleHashRoute();
  }

  // Expose pure verification API for automated parity testing
  if (typeof window !== 'undefined') {
    window.KironProhoriCertVerifier = {
      verifyCertificateParams: verifyCertificateParams,
      unlockPrivateVault: unlockPrivateVault,
      computeIntegritySignature: computeIntegritySignature,
    };
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', wireVerifierUi);
    } else {
      wireVerifierUi();
    }
  }
})();
