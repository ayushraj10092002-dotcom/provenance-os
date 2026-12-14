import { useCallback, useEffect, useState } from 'react'
import {
  API_BASE_URL,
  checkHealth,
  createArtifact,
  fetchAuditBundle,
  fetchChain,
  fetchMe,
  fetchProof,
  fetchSnapshot,
  getStoredToken,
  resetLedger,
  setStoredToken,
  tamperBlock,
  uploadBatchFileArtifacts,
  uploadFileArtifact,
  verifyChain,
} from './api/client'
import { ArtifactComposer } from './components/ArtifactComposer'
import { AuditLogModal } from './components/AuditLogModal'
import { AuthPanel } from './components/AuthPanel'
import { CertificatePage } from './components/CertificatePage'
import { ChainInspector } from './components/ChainInspector'
import { FileVerifierPanel } from './components/FileVerifierPanel'
import { LiveIntegrityHero } from './components/LiveIntegrityHero'
import { ProofReceiptModal } from './components/ProofReceiptModal'
import { SecurityVaultModal } from './components/SecurityVaultModal'
import { SnapshotCheckpointBar } from './components/SnapshotCheckpointBar'
import { VerificationBar } from './components/VerificationBar'
import { VerifyReceiptModal } from './components/VerifyReceiptModal'
import { VisualChainStrip } from './components/VisualChainStrip'
import { computeHexSha256Fingerprint } from './utils/format'
import type {
  ApiKeySummary,
  ArtifactCreateRequest,
  AuthResponse,
  BatchFileUploadPayload,
  BatchUploadResponse,
  CreatorKeySummary,
  FileUploadPayload,
  LedgerBlock,
  LedgerSnapshotResponse,
  ProvenanceProofReceipt,
  SigningMetadata,
  TamperRequest,
  UserProfile,
  VerificationResponse,
} from './types/provenance'

function parseCertificateRoute(): number | null {
  if (typeof window === 'undefined') return null
  const pathMatch = window.location.pathname.match(/^\/p\/(\d+)\/?$/)
  if (pathMatch) {
    return Number(pathMatch[1])
  }
  const proofParam = new URLSearchParams(window.location.search).get('proof')
  if (proofParam !== null && /^\d+$/.test(proofParam)) {
    return Number(proofParam)
  }
  return null
}

function App() {
  const [certificateIndex, setCertificateIndex] = useState<number | null>(() =>
    parseCertificateRoute(),
  )
  const [blocks, setBlocks] = useState<LedgerBlock[]>([])
  const [verification, setVerification] = useState<VerificationResponse | null>(null)
  const [backendOnline, setBackendOnline] = useState<boolean | null>(null)
  const [serviceName, setServiceName] = useState<string>('ProvenanceOS')

  const [currentUser, setCurrentUser] = useState<UserProfile | null>(null)
  const [apiKeys, setApiKeys] = useState<ApiKeySummary[]>([])
  const [keyHistory, setKeyHistory] = useState<CreatorKeySummary[]>([])
  const [isAuthModalOpen, setIsAuthModalOpen] = useState(false)
  const [isVaultModalOpen, setIsVaultModalOpen] = useState(false)
  const [isAuditModalOpen, setIsAuditModalOpen] = useState(false)
  const [isVerifyReceiptOpen, setIsVerifyReceiptOpen] = useState(false)

  const [isLoadingChain, setIsLoadingChain] = useState(true)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [isVerifying, setIsVerifying] = useState(false)
  const [isTampering, setIsTampering] = useState(false)
  const [isResetting, setIsResetting] = useState(false)

  const [globalError, setGlobalError] = useState<string | null>(null)
  const [composerError, setComposerError] = useState<string | null>(null)
  const [tamperError, setTamperError] = useState<string | null>(null)

  const [lastMintedBlock, setLastMintedBlock] = useState<LedgerBlock | null>(null)
  const [lastBatchResult, setLastBatchResult] = useState<BatchUploadResponse | null>(null)
  const [snapshot, setSnapshot] = useState<LedgerSnapshotResponse | null>(null)
  const [notaryMeta, setNotaryMeta] = useState<SigningMetadata | null>(null)
  const [notaryFingerprint, setNotaryFingerprint] = useState<string | null>(null)
  const [selectedBlockIndex, setSelectedBlockIndex] = useState<number | null>(null)
  const [lastTamper, setLastTamper] = useState<TamperRequest | null>(null)
  const [parentHash, setParentHash] = useState<string>('')

  const [proofBlockIndex, setProofBlockIndex] = useState<number | null>(null)
  const [proofReceipt, setProofReceipt] = useState<ProvenanceProofReceipt | null>(null)
  const [isLoadingProof, setIsLoadingProof] = useState(false)
  const [proofError, setProofError] = useState<string | null>(null)

  useEffect(() => {
    function handlePopState() {
      setCertificateIndex(parseCertificateRoute())
    }
    window.addEventListener('popstate', handlePopState)
    return () => window.removeEventListener('popstate', handlePopState)
  }, [])

  const openCertificate = useCallback((blockIndex: number) => {
    window.history.pushState({}, '', `/p/${blockIndex}`)
    setCertificateIndex(blockIndex)
  }, [])

  const backToConsole = useCallback(() => {
    window.history.pushState({}, '', '/')
    setCertificateIndex(null)
  }, [])

  const refreshProfile = useCallback(async () => {
    if (!getStoredToken()) {
      setCurrentUser(null)
      setApiKeys([])
      setKeyHistory([])
      return
    }
    try {
      const me = await fetchMe()
      setCurrentUser(me.user)
      setApiKeys(me.api_keys)
      setKeyHistory(me.key_history ?? [])
    } catch {
      setStoredToken(null)
      setCurrentUser(null)
      setApiKeys([])
      setKeyHistory([])
    }
  }, [])

  const syncLedgerState = useCallback(async () => {
    setIsLoadingChain(true)
    setGlobalError(null)
    try {
      const [health, chain, audit, snap, bundle] = await Promise.all([
        checkHealth(),
        fetchChain(),
        verifyChain(),
        fetchSnapshot(),
        fetchAuditBundle().catch(() => null),
      ])
      setBackendOnline(health.status === 'ok')
      setServiceName(health.service || 'ProvenanceOS')
      setBlocks(chain.blocks)
      setVerification(audit)
      setSnapshot(snap)
      if (bundle?.notary_signing_metadata) {
        setNotaryMeta(bundle.notary_signing_metadata)
        computeHexSha256Fingerprint(bundle.notary_signing_metadata.public_key_hex)
          .then((fp) => setNotaryFingerprint(fp))
          .catch(() => {})
      }
      await refreshProfile()
    } catch (err) {
      setBackendOnline(false)
      setGlobalError(err instanceof Error ? err.message : 'Failed to connect to backend.')
    } finally {
      setIsLoadingChain(false)
    }
  }, [refreshProfile])

  useEffect(() => {
    let cancelled = false
    async function loadInitial() {
      try {
        const [health, chain, audit, snap, bundle] = await Promise.all([
          checkHealth(),
          fetchChain(),
          verifyChain(),
          fetchSnapshot(),
          fetchAuditBundle().catch(() => null),
        ])
        if (cancelled) return
        setBackendOnline(health.status === 'ok')
        setServiceName(health.service || 'ProvenanceOS')
        setBlocks(chain.blocks)
        setVerification(audit)
        setSnapshot(snap)
        if (bundle?.notary_signing_metadata) {
          setNotaryMeta(bundle.notary_signing_metadata)
          computeHexSha256Fingerprint(bundle.notary_signing_metadata.public_key_hex)
            .then((fp) => {
              if (!cancelled) setNotaryFingerprint(fp)
            })
            .catch(() => {})
        }

        if (getStoredToken()) {
          try {
            const me = await fetchMe()
            if (!cancelled) {
              setCurrentUser(me.user)
              setApiKeys(me.api_keys)
              setKeyHistory(me.key_history ?? [])
            }
          } catch {
            setStoredToken(null)
          }
        }
      } catch (err) {
        if (cancelled) return
        setBackendOnline(false)
        setGlobalError(err instanceof Error ? err.message : 'Failed to connect to backend.')
      } finally {
        if (!cancelled) {
          setIsLoadingChain(false)
        }
      }
    }
    void loadInitial()
    return () => {
      cancelled = true
    }
  }, [])

  async function handleAuthenticated(auth: AuthResponse) {
    setStoredToken(auth.access_token)
    setCurrentUser(auth.user)
    setComposerError(null)
    setGlobalError(null)
    await refreshProfile()
  }

  function handleSignOut() {
    setStoredToken(null)
    setCurrentUser(null)
    setApiKeys([])
    setKeyHistory([])
    setIsVaultModalOpen(false)
    setLastMintedBlock(null)
  }

  async function submitAndRefresh(mintFn: () => Promise<LedgerBlock>): Promise<boolean> {
    setIsSubmitting(true)
    setComposerError(null)
    setGlobalError(null)
    try {
      const minted = await mintFn()
      setLastMintedBlock(minted)
      setLastBatchResult(null)
      setParentHash('')
      const [chain, audit, snap] = await Promise.all([
        fetchChain(),
        verifyChain(),
        fetchSnapshot(),
      ])
      setBlocks(chain.blocks)
      setVerification(audit)
      setSnapshot(snap)
      setBackendOnline(true)
      return true
    } catch (err) {
      setComposerError(err instanceof Error ? err.message : 'Failed to mint artifact.')
      return false
    } finally {
      setIsSubmitting(false)
    }
  }

  function handleCreateArtifact(payload: ArtifactCreateRequest): Promise<boolean> {
    return submitAndRefresh(() => createArtifact(payload))
  }

  function handleUploadFileArtifact(payload: FileUploadPayload): Promise<boolean> {
    return submitAndRefresh(() => uploadFileArtifact(payload))
  }

  async function handleBatchUploadFiles(payload: BatchFileUploadPayload): Promise<boolean> {
    setIsSubmitting(true)
    setComposerError(null)
    setGlobalError(null)
    try {
      const batch = await uploadBatchFileArtifacts(payload)
      setLastBatchResult(batch)
      setLastMintedBlock(batch.blocks[batch.blocks.length - 1] ?? null)
      setParentHash('')
      const [chain, audit, snap] = await Promise.all([
        fetchChain(),
        verifyChain(),
        fetchSnapshot(),
      ])
      setBlocks(chain.blocks)
      setVerification(audit)
      setSnapshot(snap)
      setBackendOnline(true)
      return true
    } catch (err) {
      setComposerError(err instanceof Error ? err.message : 'Failed to upload batch files.')
      return false
    } finally {
      setIsSubmitting(false)
    }
  }

  async function handleVerifyChain() {
    setIsVerifying(true)
    setGlobalError(null)
    setTamperError(null)
    try {
      const [audit, snap] = await Promise.all([verifyChain(), fetchSnapshot()])
      setVerification(audit)
      setBlocks(audit.blocks)
      setSnapshot(snap)
      setBackendOnline(true)
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : 'Verification request failed.')
    } finally {
      setIsVerifying(false)
    }
  }

  async function handleTamperBlock(payload: TamperRequest) {
    setIsTampering(true)
    setTamperError(null)
    setGlobalError(null)
    try {
      await tamperBlock(payload)
      setLastTamper(payload)
      const [chain, audit, snap] = await Promise.all([
        fetchChain(),
        verifyChain(),
        fetchSnapshot(),
      ])
      setBlocks(chain.blocks)
      setVerification(audit)
      setSnapshot(snap)
      setBackendOnline(true)
    } catch (err) {
      setTamperError(err instanceof Error ? err.message : 'Tamper simulation failed.')
    } finally {
      setIsTampering(false)
    }
  }

  async function handleResetLedger(seedDemo: boolean) {
    setIsResetting(true)
    setGlobalError(null)
    setComposerError(null)
    setTamperError(null)
    try {
      const result = await resetLedger(seedDemo)
      setLastMintedBlock(null)
      setLastBatchResult(null)
      setLastTamper(null)
      setParentHash('')
      setBlocks(result.blocks)
      const [audit, snap] = await Promise.all([verifyChain(), fetchSnapshot()])
      setVerification(audit)
      setSnapshot(snap)
      setBackendOnline(true)
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : 'Failed to reset ledger.')
    } finally {
      setIsResetting(false)
    }
  }

  async function handleViewProof(blockIndex: number) {
    setProofBlockIndex(blockIndex)
    setProofReceipt(null)
    setProofError(null)
    setIsLoadingProof(true)
    try {
      const receipt = await fetchProof(blockIndex)
      setProofReceipt(receipt)
    } catch (err) {
      setProofError(err instanceof Error ? err.message : 'Failed to load proof receipt.')
    } finally {
      setIsLoadingProof(false)
    }
  }

  function handleCloseProofModal() {
    setProofBlockIndex(null)
    setProofReceipt(null)
    setProofError(null)
  }

  if (certificateIndex !== null) {
    return (
      <CertificatePage
        key={certificateIndex}
        blockIndex={certificateIndex}
        currentUser={currentUser}
        onBackToConsole={backToConsole}
        onNavigateCertificate={openCertificate}
      />
    )
  }

  const latestBlock = blocks.length > 0 ? blocks[blocks.length - 1] : null

  function handleSelectStripBlock(blockIndex: number) {
    setSelectedBlockIndex(blockIndex)
    const target = document.getElementById(`ledger-block-${blockIndex}`)
    if (target) {
      target.scrollIntoView({ behavior: 'smooth', block: 'center' })
    }
  }

  return (
    <div className="bg-crypto-grid min-h-screen text-slate-900">
      <header className="sticky top-0 z-30 border-b border-slate-200/90 bg-white/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-col gap-3 px-4 py-4 lg:flex-row lg:items-center lg:justify-between sm:px-6">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-xl font-bold tracking-tight text-slate-900">
                🛡️ {serviceName}
              </h1>
              <span className="rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-700 shadow-2xs">
                v0.15 Editorial Security Console
              </span>
              <div className="flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 text-[11px]">
                <span
                  className={`h-2 w-2 rounded-full ${
                    backendOnline === null
                      ? 'bg-slate-400'
                      : backendOnline
                        ? 'bg-emerald-500'
                        : 'bg-rose-500'
                  }`}
                />
                <span className="font-medium text-slate-700">
                  {backendOnline === null
                    ? 'Checking...'
                    : backendOnline
                      ? 'Online'
                      : 'Offline'}
                </span>
                <span className="hidden font-mono text-[10px] text-slate-400 xl:inline">
                  {API_BASE_URL}
                </span>
              </div>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">
              Cryptographic Proof-of-Human &amp; Originality verification console — binary files,
              lineage, co-attestations &amp; audit proofs
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {currentUser ? (
              <>
                <div className="flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50/70 px-3 py-1.5 text-xs">
                  <span className="font-semibold text-slate-900">{currentUser.name}</span>
                  <span className="hidden text-slate-500 sm:inline">{currentUser.email}</span>
                  <span
                    title={`Ed25519 Key Fingerprint: ${currentUser.key_fingerprint}`}
                    className="rounded border border-emerald-200 bg-white px-1.5 py-0.5 font-mono text-[10px] text-emerald-700"
                  >
                    FP:{currentUser.key_fingerprint.slice(0, 8)}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setIsVaultModalOpen(true)}
                  className="rounded-xl border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-medium text-indigo-700 transition hover:bg-indigo-100"
                >
                  🔑 Security &amp; API Keys
                </button>
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-100"
                >
                  Sign Out
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => setIsAuthModalOpen(true)}
                className="rounded-xl bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-emerald-700"
              >
                🔐 Sign In / Register
              </button>
            )}

            <button
              type="button"
              onClick={() => setIsVerifyReceiptOpen(true)}
              className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-xs font-medium text-emerald-700 transition hover:bg-emerald-100"
            >
              🧾 Verify Receipt / Bundle
            </button>

            <button
              type="button"
              onClick={() => setIsAuditModalOpen(true)}
              className="rounded-xl border border-violet-200 bg-violet-50 px-3 py-1.5 text-xs font-medium text-violet-700 transition hover:bg-violet-100"
            >
              📜 Audit Log &amp; Bundle
            </button>

            <button
              type="button"
              onClick={() => void handleResetLedger(true)}
              disabled={isResetting || !currentUser}
              title={currentUser ? 'Seed 3 demo blocks' : 'Sign in to run dev reset/seed'}
              className="rounded-xl border border-sky-200 bg-sky-50 px-3 py-1.5 text-xs font-medium text-sky-700 transition hover:bg-sky-100 disabled:cursor-not-allowed disabled:opacity-45"
            >
              {isResetting ? 'Updating...' : '✨ Seed Demo'}
            </button>

            <button
              type="button"
              onClick={() => void handleResetLedger(false)}
              disabled={isResetting || !currentUser}
              title={currentUser ? 'Clear ledger_blocks' : 'Sign in to run dev reset'}
              className="rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-600 transition hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-45"
            >
              Reset Ledger
            </button>

            <button
              type="button"
              onClick={() => void syncLedgerState()}
              disabled={isLoadingChain}
              className="rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-50"
            >
              {isLoadingChain ? 'Syncing...' : 'Refresh'}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6">
        {globalError && (
          <div className="rounded-2xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">
            🚨 {globalError}
          </div>
        )}

        <LiveIntegrityHero
          verification={verification}
          snapshot={snapshot}
          notaryMeta={notaryMeta}
          notaryFingerprint={notaryFingerprint}
          isVerifying={isVerifying}
          isLoading={isLoadingChain}
          onVerifyChain={() => void handleVerifyChain()}
          onFocusBlock={handleSelectStripBlock}
          onOpenVerifyModal={() => setIsVerifyReceiptOpen(true)}
          onOpenAuditModal={() => setIsAuditModalOpen(true)}
        />

        <VisualChainStrip
          blocks={blocks}
          forensics={verification?.forensics}
          selectedBlockIndex={selectedBlockIndex}
          onSelectBlock={handleSelectStripBlock}
          onViewProof={(index) => void handleViewProof(index)}
        />

        {snapshot && <SnapshotCheckpointBar snapshot={snapshot} />}

        <VerificationBar
          blocks={blocks}
          verification={verification}
          isAuthenticated={Boolean(currentUser)}
          isVerifying={isVerifying}
          isTampering={isTampering}
          lastTamper={lastTamper}
          errorMessage={tamperError}
          onVerify={handleVerifyChain}
          onTamper={handleTamperBlock}
        />

        <FileVerifierPanel onOpenCertificate={openCertificate} />

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <ArtifactComposer
              currentUser={currentUser}
              latestBlock={latestBlock}
              parentHash={parentHash}
              onParentHashChange={setParentHash}
              isSubmitting={isSubmitting}
              errorMessage={composerError}
              lastMintedBlock={lastMintedBlock}
              lastBatchResult={lastBatchResult}
              onOpenAuth={() => setIsAuthModalOpen(true)}
              onSubmitText={handleCreateArtifact}
              onSubmitFile={handleUploadFileArtifact}
              onSubmitBatchFiles={handleBatchUploadFiles}
            />
          </div>

          <div className="lg:col-span-7">
            <ChainInspector
              blocks={blocks}
              currentUser={currentUser}
              isLoading={isLoadingChain}
              verification={verification}
              selectedBlockIndex={selectedBlockIndex}
              onSelectParentHash={(hash) => setParentHash(hash)}
              onViewProof={(index) => void handleViewProof(index)}
              onOpenCertificate={openCertificate}
              onAttested={syncLedgerState}
              onOpenAuth={() => setIsAuthModalOpen(true)}
            />
          </div>
        </div>
      </main>

      <AuthPanel
        isOpen={isAuthModalOpen}
        onClose={() => setIsAuthModalOpen(false)}
        onAuthenticated={handleAuthenticated}
      />

      <SecurityVaultModal
        isOpen={isVaultModalOpen}
        user={currentUser}
        apiKeys={apiKeys}
        keyHistory={keyHistory}
        onClose={() => setIsVaultModalOpen(false)}
        onApiKeyCreated={refreshProfile}
        onKeyRotated={refreshProfile}
      />

      <AuditLogModal
        isOpen={isAuditModalOpen}
        onClose={() => setIsAuditModalOpen(false)}
      />

      <VerifyReceiptModal
        isOpen={isVerifyReceiptOpen}
        onClose={() => setIsVerifyReceiptOpen(false)}
      />

      <ProofReceiptModal
        blockIndex={proofBlockIndex}
        receipt={proofReceipt}
        isLoading={isLoadingProof}
        errorMessage={proofError}
        onClose={handleCloseProofModal}
      />
    </div>
  )
}

export default App
