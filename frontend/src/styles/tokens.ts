/**
 * Design tokens - source unique pour les composants.
 * Les valeurs brutes de l'échelle sont dans `tailwind.config.js` (fontSize, colors) ;
 * ce fichier expose les classes utilitaires typées à utiliser partout.
 */

export const colors = {
  bg: 'bg-slate-950',
  surface: 'bg-slate-900/70',
  border: 'border-slate-800',
  accent: 'text-sky-400',
  accentBg: 'bg-sky-600',
  muted: 'text-slate-400',
  subtle: 'text-slate-500',
  text: 'text-slate-100',
  success: 'text-emerald-400',
  warning: 'text-amber-400',
  danger: 'text-red-400',
} as const

/** Échelle typographique (contraste de poids et de taille volontaire). */
export const typography = {
  pageTitle: 'text-xl font-semibold text-slate-100',
  section: 'text-[13px] font-semibold uppercase tracking-wider text-slate-400',
  cardTitle: 'text-sm font-semibold text-slate-200',
  value: 'text-2xl font-bold text-slate-100',
  valueAccent: 'text-2xl font-bold text-sky-300',
  label: 'text-[11px] font-medium uppercase tracking-wider text-slate-500',
  body: 'text-xs text-slate-300',
  meta: 'text-[10px] text-slate-500',
} as const

export const spacing = {
  xs: 'gap-1',
  sm: 'gap-2',
  md: 'gap-4',
  lg: 'gap-6',
  card: 'p-4',
} as const

export const radius = {
  card: 'rounded-xl',
  badge: 'rounded-md',
  button: 'rounded-lg',
  pill: 'rounded-full',
} as const

export const shadows = {
  card: 'shadow-lg shadow-slate-950/30',
} as const

export const layout = {
  /** Grille dashboard 12 colonnes avec gouttières uniformes. */
  dashboardGrid: 'grid grid-cols-1 gap-4 xl:grid-cols-12',
  card: 'rounded-xl border border-slate-800 bg-slate-900/70 p-4 shadow-lg shadow-slate-950/30',
  /** Empêche la troncature : à appliquer sur les enfants de flex/grid. */
  noOverflow: 'min-w-0',
  /** Scroll interne propre pour les longues listes. */
  scrollArea: 'min-h-0 overflow-y-auto',
} as const

/** États vides uniques : icône + explication + action principale. */
export const emptyState = {
  container: 'flex flex-col items-center justify-center gap-2 py-8 text-center',
  title: 'text-sm font-medium text-slate-400',
  hint: 'text-[11px] text-slate-500',
} as const
