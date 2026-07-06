<template>
  <AppLayout>
    <div class="flex flex-col h-full overflow-hidden bg-slate-50 dark:bg-gray-950">

      <!-- Header -->
      <div class="flex-shrink-0 px-5 py-3 border-b border-gray-200 dark:border-gray-800 flex items-center justify-between">
        <div class="flex items-center gap-3">
          <h1 class="text-base font-bold text-slate-900 dark:text-slate-100 tracking-wide">Live Attack Map</h1>
          <span
            :title="wsConnected ? 'WebSocket connected - live events streaming' : 'WebSocket disconnected - no live events'">
            <span class="w-1.5 h-1.5 rounded-full inline-block"
                  :class="wsConnected ? 'bg-green-500 animate-pulse' : 'bg-amber-500'"></span>
          </span>
        </div>
        <div class="flex items-center gap-4 text-[11px] text-slate-500 dark:text-slate-600">
          <span class="flex items-center gap-1.5">
            <span class="w-2 h-2 rounded-full bg-green-500 inline-block"></span>
            Honeypot server
          </span>
          <span>{{ totalCount }} events · {{ uniqueIPs }} unique IPs</span>
        </div>
      </div>

      <!-- Map + sidebar -->
      <div class="flex flex-1 min-h-0">

        <!-- Map canvas -->
        <div class="relative flex-1 min-w-0">
          <div ref="chartDiv" class="absolute inset-0"></div>

        </div>

        <!-- Stats sidebar -->
        <div class="w-64 flex-shrink-0 border-l border-gray-200 dark:border-gray-800 flex flex-col overflow-hidden bg-slate-50 dark:bg-gray-950">

          <!-- Counters -->
          <div class="p-4 border-b border-gray-200 dark:border-gray-800">
            <p class="text-[10px] font-semibold uppercase tracking-widest text-slate-500 mb-3">Attack Stats</p>
            <div class="grid grid-cols-2 gap-2">
              <div class="bg-white dark:bg-gray-900/60 border border-gray-200 dark:border-transparent rounded-lg px-3 py-2">
                <div class="text-lg font-bold text-slate-900 dark:text-slate-100 tabular-nums">{{ totalCount }}</div>
                <div class="text-[10px] text-slate-500 mt-0.5">Total Events</div>
              </div>
              <div class="bg-white dark:bg-gray-900/60 border border-gray-200 dark:border-transparent rounded-lg px-3 py-2">
                <div class="text-lg font-bold text-slate-900 dark:text-slate-100 tabular-nums">{{ uniqueIPs }}</div>
                <div class="text-[10px] text-slate-500 mt-0.5">Unique IPs</div>
              </div>
            </div>
            <div class="mt-2 grid grid-cols-2 gap-2">
              <div v-for="(count, type) in sourceTypeCounts" :key="type"
                class="bg-white dark:bg-gray-900/60 border border-gray-200 dark:border-transparent rounded-lg px-3 py-2">
                <div class="text-base font-bold tabular-nums" :style="{ color: SOURCE_HEX[type] || '#6b7280' }">{{ count }}</div>
                <div class="text-[10px] text-slate-500 mt-0.5 capitalize">{{ type }}</div>
              </div>
            </div>
          </div>

          <!-- Top attackers -->
          <div class="p-4 border-b border-gray-200 dark:border-gray-800">
            <p class="text-[10px] font-semibold uppercase tracking-widest text-slate-500 mb-3">Top Origins</p>
            <div v-if="!topCountries.length" class="text-xs text-slate-500 dark:text-slate-600">No data yet...</div>
            <div class="space-y-2">
              <div v-for="item in topCountries" :key="item.country" class="flex items-center gap-2">
                <span class="text-sm w-5 flex-shrink-0">{{ flagEmoji(item.country) }}</span>
                <span class="text-xs text-slate-700 dark:text-slate-300 font-mono w-7 flex-shrink-0">{{ item.country }}</span>
                <div class="flex-1 h-1 bg-gray-200 dark:bg-gray-800 rounded-full overflow-hidden">
                  <div class="h-full bg-red-500/60 rounded-full transition-all duration-700"
                    :style="{ width: (item.count / (topCountries[0]?.count || 1) * 100) + '%' }" />
                </div>
                <span class="text-[11px] text-slate-500 tabular-nums w-6 text-right">{{ item.count }}</span>
              </div>
            </div>
          </div>

          <!-- Recent attack feed -->
          <div class="flex-1 flex flex-col min-h-0 p-4">
            <p class="text-[10px] font-semibold uppercase tracking-widest text-slate-500 mb-3 flex-shrink-0">Recent Hits</p>
            <div class="flex-1 overflow-y-auto space-y-px hits-scroll">
              <div v-for="attack in displayAttacks" :key="attack.id"
                class="flex items-center gap-2 py-1.5 border-b border-gray-200/60 dark:border-gray-800/40">
                <span class="text-[9px] font-bold px-1 py-0.5 rounded flex-shrink-0 uppercase"
                  :class="sourceClass(attack.source_type)">
                  {{ (attack.source_type || 'unk').slice(0, 3) }}
                </span>
                <span class="text-[10px] text-slate-400 dark:text-slate-500 font-mono tabular-nums flex-shrink-0">{{ formatTime(attack.timestamp) }}</span>
                <span class="text-xs font-mono text-slate-600 dark:text-slate-400 flex-1 truncate">{{ attack.src_ip || '-' }}</span>
                <span class="text-[11px] text-slate-500 dark:text-slate-600 flex-shrink-0">{{ attack.country || '??' }}</span>
              </div>
              <div v-if="!displayAttacks.length" class="text-xs text-slate-500 dark:text-slate-600 py-2">Waiting for attacks...</div>
            </div>
          </div>

        </div>
      </div>
    </div>
  </AppLayout>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted, nextTick, watch } from 'vue'
import AppLayout from '../components/AppLayout.vue'
import api from '../api/client.js'
import { useTheme } from '../composables/useTheme.js'

import * as am5 from '@amcharts/amcharts5'
import * as am5map from '@amcharts/amcharts5/map'
import am5geodata_worldLow from '@amcharts/amcharts5-geodata/worldLow'
import am5themes_Dark from '@amcharts/amcharts5/themes/Dark'
import am5themes_Animated from '@amcharts/amcharts5/themes/Animated'

const { isDark } = useTheme()

// Per-mode palette for the amCharts canvas (ocean, land polygons, hover,
// tooltip). HTML controls switch via Tailwind dark: prefixes; the chart
// surface is canvas so it needs the colours wired explicitly.
const MAP_PALETTES = {
  dark: {
    ocean:        0x020c1b,
    land:         0x0f2540,
    landBorder:   0x1e3a5f,
    landHover:    0x1e4976,
    landActive:   0x2563eb,
    tooltipBg:    0x0f172a,
    tooltipBorder:0x334155,
    tooltipText:  0xe2e8f0,
  },
  light: {
    ocean:        0xeff6ff,   // blue-50
    land:         0xe2e8f0,   // slate-200
    landBorder:   0x94a3b8,   // slate-400
    landHover:    0xbfdbfe,   // blue-200
    landActive:   0x3b82f6,   // blue-500
    tooltipBg:    0xffffff,
    tooltipBorder:0xcbd5e1,
    tooltipText:  0x0f172a,   // slate-900
  },
}
const palette = () => MAP_PALETTES.dark

// Constants

// Map marker for your honeypot server. Set these to your server's longitude
// and latitude so attack arcs terminate at the right point on the globe.
const TARGET_LON = 11.08
const TARGET_LAT = 49.45

// How long arcs stay visible before fading (ms), per source. The rarer
// honeypots (Dionaea, Honeyd) hold for 2 h so their occasional hits linger on
// the globe; the high-volume sources (Cowrie, Decoy) hold for 1 h.
const ARC_HOLD_MS  = 60 * 60 * 1000        // default / fallback
const SOURCE_HOLD_MS = {
  dionaea: 2 * 60 * 60 * 1000,
  honeyd:  2 * 60 * 60 * 1000,
  cowrie:  1 * 60 * 60 * 1000,
  decoy:   1 * 60 * 60 * 1000,
}
const holdFor = (sourceType) => SOURCE_HOLD_MS[sourceType] ?? ARC_HOLD_MS
const ARC_FADE_MS  = 4000
// Cap concurrent on-map arcs so an active scanning storm doesn't accumulate forever.
const MAX_ACTIVE_ARCS = 200

const SOURCE_COLORS = {
  cowrie:  0xef4444,
  dionaea: 0xf97316,
  zeek:    0x06b6d4,
  honeyd:  0xa855f7,
  decoy:   0x10b981,
  unknown: 0x64748b,
}

const SOURCE_HEX = {
  cowrie:  '#ef4444',
  dionaea: '#f97316',
  zeek:    '#06b6d4',
  honeyd:  '#a855f7',
  decoy:   '#10b981',
}

const LEGEND = {
  cowrie:  '#ef4444',
  dionaea: '#f97316',
  zeek:    '#06b6d4',
  honeyd:  '#a855f7',
  decoy:   '#10b981',
}

// Country centroids as [longitude, latitude]
const CENTROIDS = {
  AF: [67.71, 33.94], AL: [20.17, 41.15], DZ: [1.66, 28.03],  AO: [17.87, -11.20],
  AR: [-63.62,-38.42], AM: [45.04, 40.07], AU: [133.78,-25.27], AT: [14.55, 47.52],
  AZ: [47.58, 40.14], BD: [90.36, 23.68], BY: [27.95, 53.71],  BE: [4.47,  50.50],
  BO: [-63.59,-16.29], BA: [17.68, 44.16], BR: [-51.93,-14.24], BG: [25.49, 42.73],
  KH: [104.99,12.57], CM: [12.35,  3.85], CA: [-96.82, 56.13], CL: [-71.54,-35.68],
  CN: [104.20,35.86], CO: [-74.30,  4.57], CR: [-83.75,  9.75], HR: [15.20, 45.10],
  CU: [-77.78,21.52], CZ: [15.47, 49.82], CD: [23.66,  -4.04], DK: [9.50,  56.26],
  DO: [-70.16,18.74], EC: [-78.18, -1.83], EG: [30.80,  26.82], SV: [-88.90,13.79],
  ET: [40.49,  9.15], FI: [25.75, 61.92], FR: [2.21,   46.23], DE: [10.45, 51.17],
  GH: [-1.02,  7.95], GR: [21.82, 39.07], GT: [-90.23, 15.78], HN: [-86.24,15.20],
  HK: [114.17,22.32], HU: [19.50, 47.16], IN: [78.96,  20.59], ID: [113.92,-0.79],
  IR: [53.69, 32.43], IQ: [43.68, 33.22], IL: [34.85,  31.05], IT: [12.57, 41.87],
  JP: [138.25,36.20], JO: [36.24, 30.59], KZ: [66.92,  48.02], KE: [37.91, -0.02],
  KP: [127.51,40.34], KR: [127.77,35.91], KW: [47.48,  29.31], KG: [74.77, 41.20],
  LA: [102.50,17.97], LV: [24.60, 56.88], LB: [35.86,  33.85], LY: [17.23, 26.34],
  LT: [23.88, 55.17], MK: [21.75, 41.61], MY: [109.70,  4.21], MX: [-102.55,23.63],
  MD: [28.37, 47.41], MN: [103.85,46.86], MA: [-7.09,  31.79], MZ: [35.53,-18.67],
  MM: [95.96, 16.87], NA: [18.49,-22.96], NL: [5.29,   52.13], NZ: [174.89,-40.90],
  NI: [-85.21,12.87], NG: [8.68,   9.08], NO: [8.47,   60.47], PK: [69.35, 30.38],
  PA: [-80.78, 8.54], PY: [-58.44,-23.44], PE: [-75.02, -9.19], PH: [121.77,12.88],
  PL: [19.15, 51.92], PT: [-8.22, 39.40], QA: [51.18,  25.35], RO: [24.97, 45.94],
  RU: [105.32,61.52], SA: [45.08, 23.89], RS: [21.01,  44.02], SG: [103.82, 1.35],
  SK: [19.70, 48.67], ZA: [22.94,-30.56], ES: [-3.75,  40.46], SD: [30.22, 12.86],
  SE: [18.64, 60.13], CH: [8.23,  46.82], SY: [38.00,  34.80], TW: [120.96,23.70],
  TJ: [71.28, 38.86], TZ: [34.89, -6.37], TH: [100.99, 15.87], TN: [9.54,  33.89],
  TR: [35.24, 38.96], TM: [58.78, 38.97], UA: [31.17,  48.38], AE: [53.85, 23.42],
  GB: [-3.44, 55.38], US: [-95.71,37.09], UY: [-55.77,-32.52], UZ: [64.59, 41.38],
  VE: [-66.59, 6.42], VN: [108.28,14.06], YE: [48.52,  15.55], ZM: [27.85,-13.13],
  ZW: [29.15,-19.02], PS: [35.23, 31.95], BH: [50.56,  26.03], OM: [55.98, 21.51],
  LK: [80.77,  7.87], NP: [84.12, 28.39], CI: [-5.55,   7.54], ML: [-1.17, 17.57],
  SN: [-14.45,14.50], SO: [46.20,  5.15], UG: [32.29,   1.37], HT: [-72.29,18.97],
  GN: [-11.35, 9.95], BF: [-1.56, 12.36], NE: [8.08,   17.61], TD: [18.73, 15.45],
}

// Reactive State

const chartDiv    = ref(null)
const wsConnected = ref(false)
// Hydrate the attacks array from localStorage SYNCHRONOUSLY (before first
// render) so the Recent Hits sidebar is already populated when the user
// returns to the page. Doing this in onMounted causes a brief flash of
// "Waiting for attacks..." that reads as a reset.
const _initialAttacks = (() => {
  try {
    const raw = localStorage.getItem('mirage_attack_map_state')
    if (!raw) return []
    const state = JSON.parse(raw)
    if (!Array.isArray(state.attacks)) return []
    const STORAGE_MAX_AGE_MS = 24 * 60 * 60 * 1000
    if (state.savedAt && Date.now() - state.savedAt > STORAGE_MAX_AGE_MS) return []
    return state.attacks
  } catch {
    return []
  }
})()
const attacks = ref(_initialAttacks)
let nextId = _initialAttacks.length
  ? Math.max(0, ..._initialAttacks.map(a => a.id ?? 0)) + 1
  : 0

// Non-reactive Chart Handles

let amRoot           = null
let chart            = null
let arcSeries        = {}
let originSeries     = null
let chartBackground  = null
let worldSeries      = null
let rotationAnimation = null
let previousPolygon   = null

// Pending setTimeout IDs - cleared on unmount to avoid orphaned fade callbacks
const pendingTimers = []

// Tracks each arc's raw data object → its paired blip data object
const arcToBlip = new Map()

// FIFO of currently-on-map arcs (oldest first) - used to evict when at MAX_ACTIVE_ARCS
const activeArcs = []
// Per-arc handles to stop the pulse animation cleanly when the arc fades out
const arcPulseAnim = new Map()
// Per-arc series reference so eviction can find the right series
const arcSeriesRef = new Map()
// Per-arc source type so eviction can preferentially drop the most-represented
// source - stops a Cowrie flood from starving Dionaea/Honeyd off the globe.
const arcTypeRef = new Map()

// Computed

const totalCount = computed(() => attacks.value.length)

const uniqueIPs = computed(() =>
  new Set(attacks.value.map(a => a.src_ip).filter(Boolean)).size
)

const sourceTypeCounts = computed(() => {
  const c = {}
  for (const a of attacks.value) {
    const t = a.source_type || 'unknown'
    c[t] = (c[t] || 0) + 1
  }
  return c
})

const topCountries = computed(() => {
  const c = {}
  for (const a of attacks.value) {
    if (a.country) c[a.country] = (c[a.country] || 0) + 1
  }
  return Object.entries(c)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([country, count]) => ({ country, count }))
})

const displayAttacks = computed(() => [...attacks.value].reverse().slice(0, 60))

// Helpers

function flagEmoji(cc) {
  if (!cc || cc.length !== 2) return '🌐'
  const base = 0x1F1E6
  return String.fromCodePoint(base + cc.charCodeAt(0) - 65, base + cc.charCodeAt(1) - 65)
}

// Format an ISO timestamp as local hh:mm. Returns empty string if unparseable
// so the column collapses gracefully for old hits without a stored timestamp.
function formatTime(ts) {
  if (!ts) return ''
  const d = new Date(ts)
  if (isNaN(d.getTime())) return ''
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
}

function sourceClass(type) {
  return {
    cowrie:  'bg-red-500/20 text-red-400',
    dionaea: 'bg-orange-500/20 text-orange-400',
    zeek:    'bg-cyan-500/20 text-cyan-400',
    honeyd:  'bg-purple-500/20 text-purple-400',
    decoy:   'bg-emerald-500/20 text-emerald-400',
  }[type] || 'bg-slate-500/20 text-slate-400'
}

// Globe Rotation Helpers

function startAutoRotation() {
  if (!chart) return
  if (rotationAnimation) { try { rotationAnimation.stop() } catch {} }
  rotationAnimation = chart.animate({
    key:      'rotationX',
    from:     chart.get('rotationX', 0),
    to:       chart.get('rotationX', 0) - 360,
    duration: 30000,
    loops:    Infinity,
  })
}

function stopAutoRotation() {
  if (rotationAnimation) {
    try { rotationAnimation.stop() } catch {}
    rotationAnimation = null
  }
}

// Chart Initialisation

function initChart() {
  if (!chartDiv.value) return
  const p = palette()

  amRoot = am5.Root.new(chartDiv.value)
  amRoot.setThemes([
    am5themes_Animated.new(amRoot),
    am5themes_Dark.new(amRoot),
  ])

  chart = amRoot.container.children.push(
    am5map.MapChart.new(amRoot, {
      panX:       'rotateX',
      panY:       'rotateY',
      wheelY:     'zoom',
      projection: am5map.geoOrthographic(),
      maxPanOut:  1,
    })
  )

  // Ocean background
  chartBackground = am5.Rectangle.new(amRoot, {
    fill:        am5.color(p.ocean),
    fillOpacity: 1,
  })
  chart.chartContainer.set('background', chartBackground)

  // World polygons with country-name tooltip

  worldSeries = chart.series.push(
    am5map.MapPolygonSeries.new(amRoot, {
      geoJSON: am5geodata_worldLow,
      exclude: ['AQ'],
    })
  )

  worldSeries.mapPolygons.template.setAll({
    fill:           am5.color(p.land),
    stroke:         am5.color(p.landBorder),
    strokeWidth:    0.6,
    interactive:    true,
    tooltipText:    '{name}',
    cursorOverStyle: 'pointer',
  })

  worldSeries.mapPolygons.template.states.create('hover', {
    fill: am5.color(p.landHover),
  })

  worldSeries.mapPolygons.template.states.create('active', {
    fill: am5.color(p.landActive),
  })

  worldSeries.mapPolygons.template.events.on('click', (ev) => {
    const polygon  = ev.target
    const centroid = polygon.geoCentroid()
    if (!centroid) return

    if (previousPolygon && previousPolygon !== polygon) {
      previousPolygon.states.applyAnimate('default')
    }
    polygon.states.applyAnimate('active')
    previousPolygon = polygon

    stopAutoRotation()
    chart.animate({ key: 'rotationX', to: -centroid.longitude, duration: 1500, easing: am5.ease.inOut(am5.ease.cubic) })
    chart.animate({ key: 'rotationY', to: Math.max(-60, Math.min(60, -centroid.latitude)), duration: 1500, easing: am5.ease.inOut(am5.ease.cubic) })
    setTimeout(startAutoRotation, 4000)
  })

  // Style the tooltip to match the current theme
  worldSeries.set('tooltip', am5.Tooltip.new(amRoot, {
    getFillFromSprite: false,
    labelText:         '{name}',
  }))
  worldSeries.get('tooltip').get('background').setAll({
    fill:         am5.color(p.tooltipBg),
    stroke:       am5.color(p.tooltipBorder),
    strokeWidth:  1,
    cornerRadiusTopLeft:     4,
    cornerRadiusTopRight:    4,
    cornerRadiusBottomLeft:  4,
    cornerRadiusBottomRight: 4,
  })
  worldSeries.get('tooltip').label.setAll({
    fill:     am5.color(p.tooltipText),
    fontSize: 12,
  })

  // Attack arc series (one per source type)

  for (const [type, colorHex] of Object.entries(SOURCE_COLORS)) {
    const series = chart.series.push(
      am5map.MapLineSeries.new(amRoot, {
        geodesic:     true,
        segmentCount: 50,
      })
    )
    series.mapLines.template.setAll({
      stroke:          am5.color(colorHex),
      strokeOpacity:   0.85,
      strokeWidth:     1.2,
      strokeDasharray: [6, 4],   // dash=6 gap=4 → 10px pattern unit
    })
    arcSeries[type] = series
  }

  // Origin blip series

  originSeries = chart.series.push(am5map.MapPointSeries.new(amRoot, {}))
  originSeries.bullets.push(function(root, _series, dataItem) {
    const colorHex = dataItem.dataContext?.colorHex ?? SOURCE_COLORS.unknown
    const circle = am5.Circle.new(root, {
      radius:      3,
      fill:        am5.color(colorHex),
      fillOpacity: 0.9,
      strokeWidth: 0,
    })
    return am5.Bullet.new(root, { sprite: circle })
  })

  // Target server - pulsing rings

  const targetSeries = chart.series.push(am5map.MapPointSeries.new(amRoot, {}))

  targetSeries.bullets.push(function(root) {
    const ring = am5.Circle.new(root, {
      radius:      5,
      fill:        am5.color(0x22c55e),
      fillOpacity: 0.25,
      strokeWidth: 0,
    })
    ring.animate({ key: 'radius',      from: 5,    to: 26,  duration: 2200, loops: Infinity, easing: am5.ease.out(am5.ease.cubic) })
    ring.animate({ key: 'fillOpacity', from: 0.25, to: 0,   duration: 2200, loops: Infinity, easing: am5.ease.out(am5.ease.cubic) })
    return am5.Bullet.new(root, { sprite: ring })
  })
  targetSeries.bullets.push(function(root) {
    const dot = am5.Circle.new(root, {
      radius:      5,
      fill:        am5.color(0x22c55e),
      stroke:      am5.color(0x000000),
      strokeWidth: 1.5,
      tooltipText: 'Honeypot server',
    })
    return am5.Bullet.new(root, { sprite: dot })
  })

  targetSeries.data.push({
    geometry: { type: 'Point', coordinates: [TARGET_LON, TARGET_LAT] },
  })

  // Pause auto-spin while the user drags; resume 1.5 s after they let go
  chart.events.on('panstarted', () => stopAutoRotation())
  chart.events.on('panended',   () => setTimeout(startAutoRotation, 1500))

  // Start spinning once GeoJSON polygons are loaded
  worldSeries.events.once('datavalidated', () => startAutoRotation())
}

// Arc Lifecycle: add → fade-in → hold → fade-out → remove

function addFadingArc(sourceType, lon, lat, holdMs = holdFor(sourceType)) {
  if (!amRoot) return
  if (holdMs <= 0) return   // event is already older than the hold window

  const type    = arcSeries[sourceType] ? sourceType : 'unknown'
  const series  = arcSeries[type]
  const colorHex = SOURCE_COLORS[sourceType] ?? SOURCE_COLORS.unknown

  // Evict when at the cap - but drop the OLDEST arc belonging to the
  // most-represented source, not the globally oldest. A Cowrie storm would
  // otherwise FIFO-evict the rare Dionaea/Honeyd arcs within minutes; this
  // keeps every honeypot visible on the globe at once.
  while (activeArcs.length >= MAX_ACTIVE_ARCS) {
    const counts = {}
    for (const a of activeArcs) {
      const t = arcTypeRef.get(a) || 'unknown'
      counts[t] = (counts[t] || 0) + 1
    }
    let evictType = 'unknown', best = -1
    for (const t in counts) if (counts[t] > best) { best = counts[t]; evictType = t }
    let idx = activeArcs.findIndex(a => (arcTypeRef.get(a) || 'unknown') === evictType)
    if (idx < 0) idx = 0   // safety: fall back to globally oldest
    const victim = activeArcs[idx]
    const vSeries = arcSeriesRef.get(victim)
    if (vSeries) removeArc(vSeries, victim)
    else activeArcs.splice(idx, 1)
  }

  // Raw data objects - used to find the right DataItem later
  const arcData = {
    geometry: {
      type: 'LineString',
      coordinates: [[lon, lat], [TARGET_LON, TARGET_LAT]],
    },
  }
  const blipData = {
    geometry: { type: 'Point', coordinates: [lon, lat] },
    colorHex,
  }

  series.data.push(arcData)
  originSeries.data.push(blipData)
  arcToBlip.set(arcData, blipData)
  arcSeriesRef.set(arcData, series)
  arcTypeRef.set(arcData, type)
  activeArcs.push(arcData)

  // Attach pulse: amCharts creates the mapLine sprite on the next render
  //    frame, not synchronously after data.push, so retry briefly until found.
  const attachPulse = (attempts) => {
    if (!arcSeriesRef.has(arcData)) return  // arc was already removed (e.g. evicted)
    const mapLine = findMapLine(series, arcData)
    if (mapLine) {
      // Animate dashoffset by one full pattern unit (dash 6 + gap 4 = 10)
      // so dashes appear to flow from attacker → target continuously.
      const anim = mapLine.animate({
        key:      'strokeDashoffset',
        from:     0,
        to:       -10,
        duration: 600,
        loops:    Infinity,
      })
      arcPulseAnim.set(arcData, anim)
      return
    }
    if (attempts > 0) {
      const id = setTimeout(() => attachPulse(attempts - 1), 30)
      pendingTimers.push(id)
    }
  }
  attachPulse(10)  // ~300 ms total budget; line stays visible at 0.7 even if pulse never attaches

  // Hold, then stop pulse and fade out
  const fadeOutId = setTimeout(() => {
    const pulse = arcPulseAnim.get(arcData)
    if (pulse) { try { pulse.stop() } catch {} arcPulseAnim.delete(arcData) }

    const line = findMapLine(series, arcData)
    if (line) {
      line.animate({
        key:      'strokeOpacity',
        to:       0,
        duration: ARC_FADE_MS,
        easing:   am5.ease.in(am5.ease.cubic),
      }).events.on('stopped', () => removeArc(series, arcData))
    } else {
      removeArc(series, arcData)
    }
  }, holdMs)
  pendingTimers.push(fadeOutId)
}


// Replay arcs for stored hits that are still within the 1-hour hold window.
// Each arc gets its REMAINING hold time so a hit captured 50 min ago will
// only stay on screen for 10 more min - matching the live lifecycle.
// Spawns staggered ~10 ms apart so 100+ replayed arcs don't all flash into
// the same animation frame; total worst-case stagger is ~2 s for the full
// 200-arc cap, which feels closer to natural traffic than a single burst.
function replayStoredArcs() {
  if (!amRoot) return
  const now = Date.now()
  const eligible = []
  for (const a of attacks.value) {
    if (a.lon == null || a.lat == null || !a.timestamp) continue
    const eventMs = new Date(a.timestamp).getTime()
    if (!Number.isFinite(eventMs)) continue
    const sourceType = a.source_type || 'unknown'
    const remaining = holdFor(sourceType) - (now - eventMs)
    if (remaining <= 0) continue
    eligible.push({ sourceType, lon: a.lon, lat: a.lat, remaining })
  }
  // Draw newest-first so the freshest activity appears immediately, then
  // older arcs fill in behind it.
  eligible.sort((a, b) => b.remaining - a.remaining)
  const step = 10  // ms between successive arc draws
  for (let i = 0; i < eligible.length; i++) {
    const e = eligible[i]
    const id = setTimeout(() => {
      addFadingArc(e.sourceType, e.lon, e.lat, e.remaining)
    }, i * step)
    pendingTimers.push(id)
  }
}

// Find the MapLine graphic for a given raw data object
function findMapLine(series, arcData) {
  let found = null
  series.dataItems.each(di => {
    if (di.dataContext === arcData) found = di.get('mapLine')
  })
  return found
}

// Remove arc + its paired origin blip from the series
function removeArc(series, arcData) {
  // Find arc index by scanning data values
  const arcIdx = series.data.values ? series.data.values.indexOf(arcData) : -1
  if (arcIdx >= 0) series.data.removeIndex(arcIdx)

  const blipData = arcToBlip.get(arcData)
  if (blipData && originSeries) {
    const blipIdx = originSeries.data.values
      ? originSeries.data.values.indexOf(blipData)
      : -1
    if (blipIdx >= 0) originSeries.data.removeIndex(blipIdx)
  }

  arcToBlip.delete(arcData)
  arcSeriesRef.delete(arcData)
  arcTypeRef.delete(arcData)
  const pulse = arcPulseAnim.get(arcData)
  if (pulse) { try { pulse.stop() } catch {} arcPulseAnim.delete(arcData) }
  const i = activeArcs.indexOf(arcData)
  if (i >= 0) activeArcs.splice(i, 1)
}

// Persistence
// Recent Hits survive a page refresh by mirroring the attacks array into
// localStorage (throttled to once per second). On mount we restore the array
// before the REST + WS fetches run; new events are deduplicated against the
// restored snapshot by timestamp so the same event never appears twice.

const STORAGE_KEY        = 'mirage_attack_map_state'
const STORAGE_MAX_AGE_MS = 24 * 60 * 60 * 1000   // drop sessions older than 24 h
let persistTimer = null

function tsOf(ev) {
  return ev.timestamp || ev['@timestamp'] || ''
}

function flushAttacks() {
  try {
    // attacks.value is already trimmed fairly per source; persist it whole so a
    // reload replays every honeypot, not just the most recent Cowrie burst.
    localStorage.setItem(STORAGE_KEY, JSON.stringify({
      attacks: attacks.value,
      savedAt: Date.now(),
    }))
  } catch {}
}

function persistAttacks() {
  if (persistTimer) return
  persistTimer = setTimeout(() => {
    persistTimer = null
    flushAttacks()
  }, 1000)
}

// pagehide fires reliably on tab close, refresh, and mobile-Safari swipe-back -
// more dependable than Vue's onUnmounted which can be skipped under pressure.
function onPageHide() {
  if (persistTimer) { clearTimeout(persistTimer); persistTimer = null }
  flushAttacks()
}

// Data Ingestion

// Stable per-event identity for the dedup Set. Two events with the same
// (timestamp, src_ip, source_type) tuple are treated as the same event;
// everything else is a distinct hit even at the same millisecond.
function eventKey(timestamp, srcIp, sourceType) {
  return `${timestamp}|${srcIp}|${sourceType}`
}

// Persistent in-memory set rebuilt from attacks on each call - avoids
// O(n²) over the cap and works even when WS payloads arrive interleaved
// with restored state.
function buildSeenSet() {
  const s = new Set()
  for (const a of attacks.value) {
    s.add(eventKey(a.timestamp || '', a.src_ip || '', a.source_type || 'unknown'))
  }
  return s
}

// forceInitial=true: called from fetchInitialData so all source types appear
// on the globe even when stored events are older than the 1-hour hold window.
// replayStoredArcs() already drew arcs for events within the window, so we
// only draw here for events that are too old for replayStoredArcs (remaining<=0),
// preventing duplicate arcs.
// Keep the newest PER_SOURCE_CAP events of EACH source so a high-volume source
// (Cowrie) can't evict the rarer ones (Dionaea/Honeyd) from the buffer - they
// stay available for the globe replay and the side-panel breakdown.
const PER_SOURCE_CAP = 120
function trimAttacksFair() {
  const byTs = (x, y) => (x.timestamp || '') < (y.timestamp || '') ? -1 : 1
  const groups = {}
  for (const a of attacks.value) {
    (groups[a.source_type || 'unknown'] ||= []).push(a)
  }
  let kept = []
  for (const t in groups) {
    groups[t].sort(byTs)
    kept = kept.concat(groups[t].slice(-PER_SOURCE_CAP))
  }
  kept.sort(byTs)
  attacks.value = kept
}

function processEvents(eventsData, forceInitial = false) {
  const seen = buildSeenSet()

  let added = false
  for (const ev of eventsData) {
    const ts         = tsOf(ev)
    const srcIp      = ev.src_ip || ''
    const sourceType = ev.source_type || 'unknown'
    const key        = eventKey(ts, srcIp, sourceType)

    const country = ev.country
    const coords  = country ? CENTROIDS[country] : null

    if (seen.has(key)) {
      if (coords && ts) {
        const elapsed   = Date.now() - new Date(ts).getTime()
        const remaining = holdFor(sourceType) - elapsed
        if (forceInitial && remaining <= 0) {
          // Event is older than the hold window so replayStoredArcs skipped it.
          // Draw it fresh with a full hold so all source types are visible on load.
          addFadingArc(sourceType, coords[0], coords[1])
        } else if (!forceInitial && remaining > 0) {
          // Live WS event already in state - redraw if still within the window.
          addFadingArc(sourceType, coords[0], coords[1], remaining)
        }
        // forceInitial + remaining > 0: replayStoredArcs already drew it - skip
        // !forceInitial + remaining <= 0: stale WS duplicate - skip
      }
      continue
    }
    seen.add(key)

    attacks.value.push({
      id:          nextId++,
      timestamp:   ts,
      source_type: sourceType,
      src_ip:      srcIp,
      country,
      lon:         coords?.[0] ?? null,
      lat:         coords?.[1] ?? null,
    })
    added = true

    if (coords) addFadingArc(sourceType, coords[0], coords[1])
  }
  if (attacks.value.length > 360) trimAttacksFair()
  if (added) persistAttacks()
}

async function fetchInitialData() {
  try {
    const { data } = await api.get('/api/map/events?limit=200')
    if (Array.isArray(data)) processEvents(data, true)
  } catch (e) {
    console.error('[AttackMap] fetch failed:', e)
  }
}

// WebSocket

let ws      = null
let wsAlive = false

function connectWS() {
  const token = localStorage.getItem('mirage_token')
  if (!token) {
    console.warn('[AttackMap] connectWS: no mirage_token in localStorage - skipping WS')
    return
  }

  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  ws = new WebSocket(`${proto}//${window.location.host}/ws/events?token=${token}`)

  ws.onopen = () => { wsConnected.value = true }

  ws.onmessage = (e) => {
    try {
      const msg = JSON.parse(e.data)
      if (msg.type === 'events' && msg.data?.length) processEvents(msg.data)
      if (msg.type === 'replay' && msg.data?.length) processEvents(msg.data)
    } catch {}
  }

  ws.onclose = (e) => {
    wsConnected.value = false
    ws = null
    console.warn('[AttackMap] WS close - code=' + e.code + ' reason=' + (e.reason || '(none)'))
    if (wsAlive) setTimeout(connectWS, 10_000)
  }

  ws.onerror = (e) => {
    console.error('[AttackMap] WS error:', e)
    ws?.close()
  }
}

// Theme application

function applyPalette() {
  if (!amRoot || !chartBackground || !worldSeries) return
  const p = palette()
  chartBackground.set('fill', am5.color(p.ocean))
  worldSeries.mapPolygons.template.setAll({
    fill:   am5.color(p.land),
    stroke: am5.color(p.landBorder),
  })
  // amCharts 5 caches state colours; rebuild the hover state with the new fill
  worldSeries.mapPolygons.template.states.create('hover', {
    fill: am5.color(p.landHover),
  })
  const tip = worldSeries.get('tooltip')
  if (tip) {
    tip.get('background').setAll({
      fill:   am5.color(p.tooltipBg),
      stroke: am5.color(p.tooltipBorder),
    })
    tip.label.set('fill', am5.color(p.tooltipText))
  }
}

// Update the chart whenever the user toggles light/dark from the sidebar.
const stopThemeWatch = watch(isDark, () => applyPalette())

// Lifecycle

onMounted(async () => {
  await nextTick()
  // Each step wrapped so a failure in one (e.g. amCharts theme not loading,
  // bad stored data triggering an exception in addFadingArc) does not
  // prevent the WebSocket connection from being attempted. The WS feed is
  // the most important thing on this page; everything else is decoration.
  try { initChart() } catch (e) { console.error('[AttackMap] initChart failed:', e) }
  // Replay any stored arc whose event timestamp is still inside the 1-hour
  // hold window. Each arc resumes with its REMAINING hold time, so a hit
  // captured 50 min ago will only stay on screen for 10 more min - matching
  // the lifecycle as if the page had never been refreshed.
  try { replayStoredArcs() } catch (e) { console.error('[AttackMap] replayStoredArcs failed:', e) }
  try { await fetchInitialData() } catch (e) { console.error('[AttackMap] fetchInitialData failed:', e) }
  wsAlive = true
  try { connectWS() } catch (e) { console.error('[AttackMap] connectWS failed:', e) }
  window.addEventListener('pagehide', onPageHide)
})

onUnmounted(() => {
  wsAlive = false
  ws?.close()
  stopThemeWatch()
  window.removeEventListener('pagehide', onPageHide)
  if (persistTimer) { clearTimeout(persistTimer); persistTimer = null }
  flushAttacks()
  for (const id of pendingTimers) clearTimeout(id)
  pendingTimers.length = 0
  for (const a of arcPulseAnim.values()) { try { a.stop() } catch {} }
  arcPulseAnim.clear()
  arcToBlip.clear()
  arcSeriesRef.clear()
  activeArcs.length = 0
  stopAutoRotation()
  previousPolygon = null
  amRoot?.dispose()
  amRoot = null
  chart = null
  chartBackground = null
  worldSeries = null
})
</script>

<style scoped>
/* Near-invisible scrollbar that only appears on hover - blends into the
 * sidebar background until the user reaches for it. */
.hits-scroll {
  scrollbar-width: thin;
  scrollbar-color: transparent transparent;
  transition: scrollbar-color 0.2s ease;
}
.hits-scroll:hover {
  scrollbar-color: #cbd5e1 transparent;
}
.hits-scroll::-webkit-scrollbar {
  width: 2px;
}
.hits-scroll::-webkit-scrollbar-track {
  background: transparent;
}
.hits-scroll::-webkit-scrollbar-thumb {
  background: transparent;
  border-radius: 1px;
  transition: background 0.2s ease;
}
.hits-scroll:hover::-webkit-scrollbar-thumb {
  background: #cbd5e1;
}
:global(.dark) .hits-scroll:hover {
  scrollbar-color: #334155 transparent;
}
:global(.dark) .hits-scroll:hover::-webkit-scrollbar-thumb {
  background: #334155;
}
</style>
