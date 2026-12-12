import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { generateSceneSafeManualPdfBytes } from './manualPdfGenerator';

test('generateSceneSafeManualPdfBytes produces valid 2-page PDF 1.4 binary', () => {
  const bytes = generateSceneSafeManualPdfBytes();
  assert.ok(bytes.byteLength > 4000, 'PDF binary should be at least 4KB');

  const text = new TextDecoder().decode(bytes);
  assert.ok(text.startsWith('%PDF-1.4\n'), 'Must start with PDF 1.4 header');
  assert.ok(text.trimEnd().endsWith('%%EOF'), 'Must end with %%EOF');
  assert.ok(text.includes('/Count 2'), 'Must contain 2 pages');
  assert.ok(
    text.includes('SceneSafe  —  Read-Only Proof Cockpit Manual'),
    'Must include manual title'
  );

  fs.mkdirSync('public', { recursive: true });
  fs.writeFileSync('public/SceneSafe_User_Manual.pdf', bytes);
});
