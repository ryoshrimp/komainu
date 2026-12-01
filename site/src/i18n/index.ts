// 言語と UI の文言。lib/ と data/ は import しない。
import { en, type Ui } from './en';
import { ja } from './ja';

export type { Ui };
export type Lang = 'en' | 'ja';
export const langs: readonly Lang[] = ['en', 'ja'];
export const otherLang = (lang: Lang): Lang => (lang === 'en' ? 'ja' : 'en');

/** 言語の名前。切り替えのリンクに、その言語で書く。 */
export const langName: Record<Lang, string> = { en: 'English', ja: '日本語' };

export type StatusKind = 'met' | 'configured' | 'partial' | 'gap' | 'not-implemented' | 'not-applicable';

/** 両方の言語で書く文。 */
export type Localized<T = string> = Record<Lang, T>;

/** サイト内のパス（言語の接頭辞なし、'/' で始まる）をその言語のパスにする。'#' や '?' はそのまま残す。 */
export function localePath(lang: Lang, path: string): string {
  return lang === 'en' ? path : `/ja${path}`;
}

/** Astro.url.pathname から言語の接頭辞を外す。 */
export function stripLang(pathname: string): string {
  return pathname.replace(/^\/ja(?=\/|$)/, '') || '/';
}

export function ui(lang: Lang): Ui {
  return lang === 'en' ? en : ja;
}
