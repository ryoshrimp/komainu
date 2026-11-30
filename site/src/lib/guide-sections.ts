// docs/getting-started.md を「## 見出し」ごとに分け、どの節をどのページに出すかを決める。
import { readRepoFile } from './repo';

export const GUIDE_SOURCE = 'docs/getting-started.md';

export interface GuidePage {
  slug: string;
  title: string;
  /** docs/getting-started.md の「## 」見出し。変わったらビルドを止める。 */
  heading: string;
  group: 'first' | 'guides';
}

export const guidePages: GuidePage[] = [
  { slug: 'authorization-code', title: 'Authorization code flow', heading: '6. Authorization code', group: 'first' },
  { slug: 'signing-keys', title: 'Signing keys', heading: '7. Enable signing keys (optional)', group: 'guides' },
  { slug: 'jwt-access-tokens', title: 'JWT access tokens', heading: 'JWT access tokens', group: 'guides' },
  { slug: 'token-introspection', title: 'Token introspection', heading: 'Token introspection', group: 'guides' },
  { slug: 'native-apps', title: 'Native apps', heading: 'Native apps', group: 'guides' },
  { slug: 'browser-based-apps', title: 'Browser-based apps', heading: 'Browser-based apps (SPA)', group: 'guides' },
  { slug: 'operations', title: 'Operations', heading: 'Operations notes', group: 'guides' },
];

/** GitHub が見出しに付ける id と同じ作り方。 */
export function slugify(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^\p{L}\p{N} _-]/gu, '')
    .replaceAll(' ', '-');
}

export interface Section {
  heading: string;
  body: string;
}

let cache: Section[] | undefined;

export function guideSections(): Section[] {
  if (cache) return cache;
  const sections: Section[] = [];
  let inFence = false;
  for (const line of readRepoFile(GUIDE_SOURCE).split('\n')) {
    if (line.startsWith('```')) inFence = !inFence;
    const heading = inFence ? undefined : line.match(/^## (.+)$/)?.[1];
    if (heading) {
      sections.push({ heading: heading.trim(), body: '' });
    } else if (sections.length > 0) {
      sections[sections.length - 1]!.body += `${line}\n`;
    }
  }
  for (const page of guidePages) {
    if (!sections.some((s) => s.heading === page.heading)) {
      throw new Error(`${GUIDE_SOURCE}: 見出し「## ${page.heading}」が見つかりません（src/lib/guide-sections.ts を直してください）`);
    }
  }
  cache = sections;
  return sections;
}

/** docs/getting-started.md の #anchor を、サイトのどの URL に当たるかへ直す。 */
export function guideHref(anchor: string): string {
  for (const section of guideSections()) {
    const page = guidePages.find((p) => p.heading === section.heading);
    const base = page ? `/get-started/${page.slug}/` : '/get-started/';
    if (slugify(section.heading) === anchor) return base;
    const subs = [...section.body.matchAll(/^###+ (.+)$/gm)].map((m) => slugify(m[1]!.trim()));
    if (subs.includes(anchor)) return page ? `${base}#${anchor}` : base;
  }
  return '/get-started/';
}
