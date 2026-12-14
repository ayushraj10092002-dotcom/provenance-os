export interface DiffLine {
  kind: 'context' | 'added' | 'removed'
  text: string
}

export interface RevisionDiffSummary {
  lines: DiffLine[]
  addedLines: number
  removedLines: number
  addedWords: number
  removedWords: number
}

function countWords(text: string): number {
  const trimmed = text.trim()
  return trimmed ? trimmed.split(/\s+/).length : 0
}

/** Compute an LCS line-level diff and word-change counts between parent and child text. */
export function computeRevisionDiff(oldText: string, newText: string): RevisionDiffSummary {
  const oldLines = oldText.split(/\r?\n/)
  const newLines = newText.split(/\r?\n/)
  const m = oldLines.length
  const n = newLines.length

  const dp: number[][] = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0))
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (oldLines[i] === newLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1])
      }
    }
  }

  const lines: DiffLine[] = []
  let i = 0
  let j = 0
  let addedLines = 0
  let removedLines = 0
  let addedWords = 0
  let removedWords = 0

  while (i < m && j < n) {
    if (oldLines[i] === newLines[j]) {
      lines.push({ kind: 'context', text: oldLines[i] })
      i += 1
      j += 1
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      lines.push({ kind: 'removed', text: oldLines[i] })
      removedLines += 1
      removedWords += countWords(oldLines[i])
      i += 1
    } else {
      lines.push({ kind: 'added', text: newLines[j] })
      addedLines += 1
      addedWords += countWords(newLines[j])
      j += 1
    }
  }

  while (i < m) {
    lines.push({ kind: 'removed', text: oldLines[i] })
    removedLines += 1
    removedWords += countWords(oldLines[i])
    i += 1
  }

  while (j < n) {
    lines.push({ kind: 'added', text: newLines[j] })
    addedLines += 1
    addedWords += countWords(newLines[j])
    j += 1
  }

  return { lines, addedLines, removedLines, addedWords, removedWords }
}
