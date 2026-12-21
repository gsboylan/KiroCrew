/**
 * Conductor mode Board > Status > Recap: beside its running milestones, the
 * Recap counts the running sessions that a worker, not the main chat,
 * dispatched ("3 running + 3 children"). With none of those running, the
 * running part is the milestone count alone. A crew with no milestones keeps
 * the worker counts, which already include every depth.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Provider } from 'react-redux'
import { createTestStore } from '../../../test/helpers'

const api = vi.hoisted(() => ({ crewWorkers: vi.fn(), crewBoard: vi.fn(), sessionSummary: vi.fn() }))
vi.mock('../../../api/client', () => ({ api }))
vi.mock('../../../hooks/usePanelTabs', () => ({ openPanelView: vi.fn() }))

import ConductorModeCrewPanel from './ConductorModeCrewPanel'
import { crewBoardQueryKey, type WorkBoardItem } from '../../../api/crewBoard'
import type { CrewWorker } from '../../../types'
import { crewWorkersQueryKey } from './CrewWorkerList'

const ITEM = (item_id: string, title: string): WorkBoardItem => ({
  schema: 1, item_id, title, acceptance: { kind: 'human_approval' }, state: 'open', verdict: null,
  decision: '', round: 1, fails: 0, status: 'progress', summary: 'Working on it.', artifacts: {}, pr: null,
  last_report_at: '2026-12-21T10:05:00Z', created_at: '2026-12-21T10:00:00Z', closed_at: null, decided_at: null,
  orphaned: false, stale: false, acceptance_concrete: true, outstanding: false, terminal: false, alive: 'running', events: [],
  reason: null, awaits_person: false,
} as WorkBoardItem)

const W = (key: string, by: string, group: CrewWorker['group'] = 'working', ledger_item = ''): CrewWorker => ({
  key, title: `Worker ${key}`, agent: 'kirocrew-worker', status: group === 'working' ? 'working' : 'idle', group,
  last_activity: '', ledger_item, created_by: by, dispatched_by: by,
})

const BOARD = {
  conductor: { schema: 1, slot_key: 'root-1', goal: 'Fix the login bug.', round: 1, depth: 0, parent_item: null, created_at: '' },
  conductor_alive: 'idle', take_over_available: false,
  items: [ITEM('it_a', 'Login fix'), ITEM('it_b', 'Docs'), ITEM('it_c', 'Release notes')],
}

/** The main chat's own workers A, B, and C, each bound to one milestone. */
const FIRST_LEVEL = [W('a', 'root-1', 'working', 'it_a'), W('b', 'root-1', 'working', 'it_b'), W('c', 'root-1', 'working', 'it_c')]

function renderPanel() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const store = createTestStore({ dashboard: { slots: [] } } as never)
  render(<QueryClientProvider client={qc}><Provider store={store}><ConductorModeCrewPanel root="root-1" viewing="root-1" active /></Provider></QueryClientProvider>)
  return qc
}

/** Returns the Recap after the board, worker list, and summary reads have all settled. Each read settles on its own. */
async function recapReady(qc: QueryClient) {
  await waitFor(() => {
    for (const key of [crewBoardQueryKey('root-1'), crewWorkersQueryKey('root-1'), ['session-summary', 'root-1']]) {
      expect(qc.getQueryState(key)).toMatchObject({ status: 'success', fetchStatus: 'idle' })
    }
  })
  return screen.getByTestId('conductor-mode-recap')
}

describe('Conductor mode Recap: running sessions below the first level', () => {
  beforeEach(() => {
    Object.values(api).forEach(mock => mock.mockReset())
    vi.setSystemTime(new Date('2026-12-21T11:00:00Z'))
    api.crewBoard.mockResolvedValue(BOARD)
    api.sessionSummary.mockResolvedValue({ enabled: false, stale: false, intents: [], constraints: [], generated_at: null, user_turns: null, last_activity: null })
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.clearAllMocks()
  })

  it('counts them beside the running milestones, and the Workers heading keeps every depth', async () => {
    api.crewWorkers.mockResolvedValue({ root: 'root-1', workers: [...FIRST_LEVEL, W('a1', 'a'), W('a1a', 'a1'), W('b1', 'b')] })
    const recap = await recapReady(renderPanel())
    expect(recap).toHaveTextContent(/^0 of 3 done; 3 running \+ 3 children\.$/)
    fireEvent.click(screen.getByTestId('conductor-mode-view-list'))
    expect(screen.getByText('Crew · 6 sessions · 6 running')).toBeInTheDocument()
  })

  it('reads the milestone count alone when none of them runs', async () => {
    api.crewWorkers.mockResolvedValue({ root: 'root-1', workers: [...FIRST_LEVEL, W('a1', 'a', 'waiting'), W('b1', 'b', 'done')] })
    const recap = await recapReady(renderPanel())
    expect(recap).toHaveTextContent(/^0 of 3 done; 3 running\.$/)
  })

  it('leaves a crew with no milestones to its worker counts, which include every depth', async () => {
    api.crewBoard.mockResolvedValue({ ...BOARD, items: [] })
    api.crewWorkers.mockResolvedValue({ root: 'root-1', workers: [...FIRST_LEVEL, W('a1', 'a'), W('a1a', 'a1'), W('b1', 'b')] })
    const recap = await recapReady(renderPanel())
    expect(recap).toHaveTextContent(/^0 of 6 done; 6 running\.$/)
  })
})
