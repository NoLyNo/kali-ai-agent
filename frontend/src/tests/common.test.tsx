import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { Empty, SeverityBadge, StatusBadge, fmtDate } from '../components/common'

describe('common UI helpers', () => {
  it('renders a severity badge with its label', () => {
    render(<SeverityBadge value="critical" />)
    expect(screen.getByText('critical')).toBeInTheDocument()
  })

  it('falls back to the info style for unknown severities', () => {
    const { container } = render(<SeverityBadge value="weird" />)
    expect(container.textContent).toBe('weird')
    expect(container.firstElementChild?.className).toContain('bg-slate-600/40')
  })

  it('renders a status badge', () => {
    render(<StatusBadge value="ok" />)
    expect(screen.getByText('ok')).toBeInTheDocument()
  })

  it('renders empty states', () => {
    render(<Empty text="rien à afficher" />)
    expect(screen.getByText('rien à afficher')).toBeInTheDocument()
  })

  it('formats dates and handles missing values', () => {
    expect(fmtDate(null)).toBe('—')
    const formatted = fmtDate('2026-12-22T10:00:00Z')
    expect(formatted).not.toBe('2026-12-22T10:00:00Z')
    expect(formatted.length).toBeGreaterThan(4)
  })
})
