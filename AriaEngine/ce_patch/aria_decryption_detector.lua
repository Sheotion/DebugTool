-- ============================================================================
-- Aria Engine - Cheat Engine Max-Level Malware Forensics Upgrade
-- Drop into: <Cheat Engine>\bin\autorun\aria_decryption_detector.lua
-- Features:
--   1. Full "Aria Engine" rebrand + custom icon on MainForm & MemoryView
--   2. Launch & Immediate Early Attach (CREATE_SUSPENDED -> debugProcess -> baseline)
--   3. Function Decryption / Deobfuscation Detector: shows decrypted form + % near every function
--   4. Memory Page Decryption & Re-Locked Retention: snapshots decrypted pages and displays
--      the retained decrypted page directly beside pages that lock again (PAGE_NOACCESS/READONLY)
-- ============================================================================

local ARIA_MIN_CONFIDENCE = 68.0
local ARIA_POLL_MS = 35

-- State stores
local retainedPages = {}      -- [baseAddr] = { baseStr, size, protInit, protNow, isLocked, pct, entBefore, entAfter, scheme, decryptedBytes, previewText, capturedAt, relockedAt }
local baselineEntropy = {}    -- [baseAddr] = number
local functionCache = {}      -- [fnAddr]   = { pct, scheme, decryptedBytes, decryptedDisasm, asciiStr }
local earlyAttachActive = false
local monitorTimer = nil
local ariaForm = nil
local pageListView = nil
local detailMemo = nil

-- 1. Rebrand Cheat Engine forms & apply custom Aria icon
local function applyAriaBranding()
  local iconPath = getCheatEngineDir() .. 'aria_engine.ico'
  local mf = getMainForm()
  if mf then
    mf.Caption = 'Aria Engine'
    if fileExists(iconPath) then
      pcall(function() mf.Icon.LoadFromFile(iconPath) end)
    end
  end
  local mv = getMemoryViewForm()
  if mv then
    mv.Caption = 'Aria Engine — Memory & Decryption View'
    if fileExists(iconPath) then
      pcall(function() mv.Icon.LoadFromFile(iconPath) end)
    end
  end
end

-- 2. Shannon Entropy & Multi-Scheme Deobfuscation Scorer
local function computeEntropy(bytes)
  if not bytes or #bytes == 0 then return 0.0 end
  local counts = {}
  for i = 1, #bytes do
    local b = bytes[i]
    counts[b] = (counts[b] or 0) + 1
  end
  local ent = 0.0
  local n = #bytes
  for _, c in pairs(counts) do
    local p = c / n
    ent = ent - p * (math.log(p) / math.log(2))
  end
  return ent
end

local function scoreX64Plaintext(bytes)
  if not bytes or #bytes < 12 then return 0.0 end
  local score = 0.0
  local prologues = 0
  local rets = 0
  local printable = 0

  for i = 1, #bytes - 4 do
    local b0, b1, b2, b3 = bytes[i], bytes[i+1], bytes[i+2], bytes[i+3]
    if b0 == 0x48 and b1 == 0x89 and b2 == 0x5C and b3 == 0x24 then
      prologues = prologues + 1
    elseif b0 == 0x48 and b1 == 0x83 and b2 == 0xEC then
      prologues = prologues + 1
    elseif b0 == 0x55 and b1 == 0x48 and b2 == 0x8B and b3 == 0xEC then
      prologues = prologues + 1
    elseif b0 == 0x40 and (b1 == 0x53 or b1 == 0x55 or b1 == 0x57) and b2 == 0x48 and b3 == 0x83 then
      prologues = prologues + 1
    end
    if b0 == 0xC3 then rets = rets + 1 end
    if (b0 >= 0x20 and b0 <= 0x7E) or b0 == 0x00 then printable = printable + 1 end
  end

  if #bytes >= 2 and bytes[1] == 0x4D and bytes[2] == 0x5A then
    score = score + 35.0 -- DOS MZ header
  end
  score = score + math.min(42.0, prologues * 13.0)
  if rets > 0 then score = score + math.min(12.0, rets * 2.5) end

  local ent = computeEntropy(bytes)
  if ent >= 3.2 and ent <= 6.45 then score = score + 18.0 end
  if (printable / #bytes) > 0.42 then score = score + 12.0 end
  return math.min(99.5, score)
end

local function detectBestDecryption(rawBytes)
  if not rawBytes or #rawBytes < 12 then return nil end
  local bestPct = scoreX64Plaintext(rawBytes)
  local bestScheme = 'Direct / Runtime Plaintext'
  local bestBytes = rawBytes

  -- Single-byte XOR sweep (0x01..0xFF)
  for key = 1, 255 do
    local cand = {}
    for i = 1, #rawBytes do
      cand[i] = bxor(rawBytes[i], key)
    end
    local pct = scoreX64Plaintext(cand)
    if pct > bestPct + 6.0 then
      bestPct = pct
      bestScheme = string.format('Single-Byte XOR (0x%02X)', key)
      bestBytes = cand
    end
  end

  -- Byte-Add offset sweep (0x01..0xFF)
  for delta = 1, 255 do
    local cand = {}
    for i = 1, #rawBytes do
      cand[i] = (rawBytes[i] - delta) % 256
    end
    local pct = scoreX64Plaintext(cand)
    if pct > bestPct + 8.0 then
      bestPct = pct
      bestScheme = string.format('Byte-Add Offset (0x%02X)', delta)
      bestBytes = cand
    end
  end

  if bestPct < ARIA_MIN_CONFIDENCE then return nil end
  return {
    pct = bestPct,
    scheme = bestScheme,
    bytes = bestBytes,
    entBefore = computeEntropy(rawBytes),
    entAfter = computeEntropy(bestBytes)
  }
end

local function bytesToHexPreview(bytes, limit)
  local out = {}
  local n = math.min(#bytes, limit or 24)
  for i = 1, n do
    out[#out + 1] = string.format('%02X', bytes[i])
  end
  return table.concat(out, ' ')
end

local function bytesToAscii(bytes, limit)
  local out = {}
  local n = math.min(#bytes, limit or 48)
  for i = 1, n do
    local b = bytes[i]
    out[#out + 1] = (b >= 32 and b <= 126) and string.char(b) or '.'
  end
  return table.concat(out)
end

local function protectName(prot)
  if prot == PAGE_NOACCESS then return 'PAGE_NOACCESS'
  elseif prot == PAGE_READONLY then return 'PAGE_READONLY'
  elseif prot == PAGE_READWRITE then return 'PAGE_READWRITE'
  elseif prot == PAGE_EXECUTE_READ then return 'PAGE_EXECUTE_READ'
  elseif prot == PAGE_EXECUTE_READWRITE then return 'PAGE_EXECUTE_READWRITE'
  else return string.format('0x%X', prot or 0) end
end

local function isLockedProt(prot)
  return prot == PAGE_NOACCESS or prot == PAGE_READONLY or band(prot or 0, PAGE_GUARD) ~= 0
end

-- 3. Refresh Aria Page Retention UI (keeps decrypted snapshots right next to locked pages)
local function refreshRetentionUI()
  if not pageListView then return end
  pageListView.Items.Clear()
  local addrs = {}
  for addr in pairs(retainedPages) do addrs[#addrs + 1] = addr end
  table.sort(addrs)

  for _, addr in ipairs(addrs) do
    local p = retainedPages[addr]
    local item = pageListView.Items.Add()
    item.Caption = p.baseStr
    item.SubItems.Add(p.isLocked and ('LOCKED (' .. protectName(p.protNow) .. ') -> RETAINED NEARBY') or ('ACTIVE (' .. protectName(p.protNow) .. ')'))
    item.SubItems.Add(string.format('%.1f%%', p.pct))
    item.SubItems.Add(string.format('%.2f -> %.2f', p.entBefore, p.entAfter))
    item.SubItems.Add(p.scheme)
    item.SubItems.Add(bytesToHexPreview(p.decryptedBytes, 16))
    item.Data = addr
  end
end

-- 4. Continuous Page Decryption & Lock-Retention Scanner
function ariaScanPagesAndRetain()
  local pid = getOpenedProcessID()
  if not pid or pid == 0 then return end
  local regions = enumMemoryRegions()
  if not regions then return end

  local changed = false
  for _, r in ipairs(regions) do
    local base = r.BaseAddress
    local prot = r.Protect
    local existing = retainedPages[base]

    if existing and isLockedProt(prot) and not existing.isLocked then
      existing.isLocked = true
      existing.protNow = prot
      existing.relockedAt = os.clock()
      changed = true
      print(string.format('[Aria Engine] Page 0x%X locked again (%s) -> Decrypted snapshot (%.1f%%) pinned nearby!', base, protectName(prot), existing.pct))
    elseif (not isLockedProt(prot)) and r.RegionSize <= 0x100000 then
      local bytes = readBytes(base, math.min(r.RegionSize, 4096), true)
      if bytes and #bytes >= 64 then
        local ent = computeEntropy(bytes)
        if not baselineEntropy[base] then baselineEntropy[base] = ent end
        local res = detectBestDecryption(bytes)
        if res and (not existing or res.pct > existing.pct) then
          retainedPages[base] = {
            baseStr = string.format('0x%016X', base),
            size = r.RegionSize,
            protInit = prot,
            protNow = prot,
            isLocked = false,
            pct = res.pct,
            entBefore = baselineEntropy[base],
            entAfter = res.entAfter,
            scheme = res.scheme,
            decryptedBytes = res.bytes,
            capturedAt = os.clock(),
            relockedAt = nil
          }
          changed = true
        end
      end
    end
  end

  if changed then refreshRetentionUI() end
end

-- 5. Function Decryption Detector near every function in Disassembler View
local function inspectFunctionNearAddress(addr)
  if not addr then return end
  local bytes = readBytes(addr, 128, true)
  if not bytes then return end
  local res = detectBestDecryption(bytes)
  if res then
    local symName = string.format('aria_dec_%.0f_pct_%X', res.pct, addr)
    pcall(function() setUserdefinedSymbol(symName, addr) end)
    functionCache[addr] = res

    -- Also show decrypted preview near the function in Aria detail pane
    if detailMemo then
      detailMemo.Lines.Text = string.format(
        'Function @ 0x%016X\r\nDecryption Detection: %.1f%% (%s)\r\nEntropy: %.2f -> %.2f\r\nDecrypted Bytes: %s\r\nRecovered ASCII: %s',
        addr, res.pct, res.scheme, res.entBefore, res.entAfter,
        bytesToHexPreview(res.bytes, 32), bytesToAscii(res.bytes, 64)
      )
    end
  end
end

-- 6. Build Aria Engine Page Retention & Function Decryption Window
local function openAriaDetectorWindow()
  if ariaForm then
    ariaForm.show()
    refreshRetentionUI()
    return
  end

  ariaForm = createForm(true)
  ariaForm.Caption = 'Aria Engine — Decryption Detector & Locked-Page Retention'
  ariaForm.Width = 980
  ariaForm.Height = 560
  local iconPath = getCheatEngineDir() .. 'aria_engine.ico'
  if fileExists(iconPath) then pcall(function() ariaForm.Icon.LoadFromFile(iconPath) end) end

  local btnScan = createButton(ariaForm)
  btnScan.Caption = 'Scan Pages & Functions Now'
  btnScan.Left = 12
  btnScan.Top = 10
  btnScan.Width = 200
  btnScan.OnClick = function() ariaScanPagesAndRetain() end

  local btnLaunch = createButton(ariaForm)
  btnLaunch.Caption = 'Launch & Attach Immediately...'
  btnLaunch.Left = 224
  btnLaunch.Top = 10
  btnLaunch.Width = 220
  btnLaunch.OnClick = function()
    local dlg = createOpenDialog(ariaForm)
    dlg.Filter = 'Executables (*.exe)|*.exe|All files (*.*)|*.*'
    if dlg.Execute() then
      ariaLaunchAndAttachEarly(dlg.FileName)
    end
  end

  pageListView = createListView(ariaForm)
  pageListView.Left = 12
  pageListView.Top = 46
  pageListView.Width = 950
  pageListView.Height = 310
  pageListView.ViewStyle = vsReport
  pageListView.ReadOnly = true
  pageListView.RowSelect = true

  local cols = {
    { 'Page Base', 145 },
    { 'Live State / Adjacent Retained Snapshot', 240 },
    { 'Detect %', 75 },
    { 'Entropy Δ', 105 },
    { 'Detected Cipher', 165 },
    { 'Retained Decrypted Bytes', 210 }
  }
  for _, c in ipairs(cols) do
    local col = pageListView.Columns.Add()
    col.Caption = c[1]
    col.Width = c[2]
  end

  detailMemo = createMemo(ariaForm)
  detailMemo.Left = 12
  detailMemo.Top = 366
  detailMemo.Width = 950
  detailMemo.Height = 175
  detailMemo.ReadOnly = true
  detailMemo.Font.Name = 'Consolas'

  pageListView.OnSelectItem = function(_, item, selected)
    if selected and item and item.Data then
      local p = retainedPages[item.Data]
      if p and detailMemo then
        detailMemo.Lines.Text = string.format(
          'Page %s | Status: %s | Detection: %.1f%%\r\nScheme: %s | Entropy: %.2f -> %.2f\r\nRetained Decrypted Bytes: %s\r\nASCII Preview: %s',
          p.baseStr,
          p.isLocked and ('LOCKED (' .. protectName(p.protNow) .. ') — Showing Retained Decrypted Snapshot') or 'ACTIVE DECRYPTED',
          p.pct, p.scheme, p.entBefore, p.entAfter,
          bytesToHexPreview(p.decryptedBytes, 64),
          bytesToAscii(p.decryptedBytes, 96)
        )
      end
    end
  end

  refreshRetentionUI()
end

-- 7. Launch & Immediate Early Attach API
function ariaLaunchAndAttachEarly(exePath)
  if not exePath or exePath == '' then return end
  retainedPages = {}
  baselineEntropy = {}
  earlyAttachActive = true
  -- true = launch suspended & attach debugger immediately before entry point executes
  createProcess(exePath, '', true)
  debugProcess()
  ariaScanPagesAndRetain()
  openAriaDetectorWindow()
  print('[Aria Engine] Launched and early-attached before entry point: ' .. exePath)
end

-- Start continuous background page retention scanner when a process is opened
local function ensureMonitorTimer()
  if monitorTimer then return end
  monitorTimer = createTimer(getMainForm())
  monitorTimer.Interval = ARIA_POLL_MS
  monitorTimer.OnTimer = function()
    if getOpenedProcessID() ~= 0 then
      ariaScanPagesAndRetain()
    end
  end
end

-- Register Main Menu entries in Aria Engine
local mf = getMainForm()
if mf and mf.Menu then
  local ariaMenu = createMenuItem(mf.Menu)
  ariaMenu.Caption = 'Aria Detector'
  mf.Menu.Items.Add(ariaMenu)

  local miLaunch = createMenuItem(ariaMenu)
  miLaunch.Caption = 'Launch & Attach Immediately (Early Page Capture)...'
  miLaunch.OnClick = function()
    local dlg = createOpenDialog(mf)
    dlg.Filter = 'Executables (*.exe)|*.exe|All files (*.*)|*.*'
    if dlg.Execute() then
      ariaLaunchAndAttachEarly(dlg.FileName)
    end
  end
  ariaMenu.Add(miLaunch)

  local miRetention = createMenuItem(ariaMenu)
  miRetention.Caption = 'Open Decryption & Locked-Page Retention View'
  miRetention.OnClick = function() openAriaDetectorWindow() end
  ariaMenu.Add(miRetention)
end

-- Hook Disassembler selection to annotate near every function with decrypted form
local mv = getMemoryViewForm()
if mv and mv.DisassemblerView then
  mv.DisassemblerView.OnSelectionChange = function()
    inspectFunctionNearAddress(mv.DisassemblerView.SelectedAddress)
  end
end

applyAriaBranding()
ensureMonitorTimer()
