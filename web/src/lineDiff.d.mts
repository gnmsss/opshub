export interface LineDiffRow {
  kind: 'same' | 'del' | 'add'
  line: string
  oldLine: number | null
  newLine: number | null
}

export interface LineDiffSummary {
  added: number
  removed: number
  unchanged: number
}

export function computeLineDiff(before: string, after: string): LineDiffRow[]
export function summarizeLineDiff(rows: LineDiffRow[]): LineDiffSummary
