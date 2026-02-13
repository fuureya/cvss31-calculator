<script setup>
import { ref, computed } from 'vue'

// Metrics state
const attackVector = ref('N')
const attackComplexity = ref('L')
const privilegesRequired = ref('N')
const userInteraction = ref('N')
const scope = ref('U')
const confidentiality = ref('N')
const integrity = ref('N')
const availability = ref('N')

// Copy notification
const showCopyNotification = ref(false)

// Metric options dengan deskripsi bahasa Indonesia
const metrics = {
  attackVector: {
    title: 'Attack Vector (AV)',
    description: 'Metrik ini mencerminkan konteks di mana eksploitasi kerentanan dimungkinkan.',
    options: [
      { value: 'N', label: 'Network', desc: 'Dapat diserang dari jarak jauh melalui jaringan' },
      { value: 'A', label: 'Adjacent', desc: 'Memerlukan akses ke jaringan lokal yang sama' },
      { value: 'L', label: 'Local', desc: 'Memerlukan akses lokal ke sistem' },
      { value: 'P', label: 'Physical', desc: 'Memerlukan akses fisik ke perangkat' }
    ]
  },
  attackComplexity: {
    title: 'Attack Complexity (AC)',
    description: 'Metrik ini menggambarkan kondisi di luar kendali penyerang yang harus ada untuk mengeksploitasi kerentanan.',
    options: [
      { value: 'L', label: 'Low', desc: 'Tidak ada kondisi khusus yang diperlukan' },
      { value: 'H', label: 'High', desc: 'Memerlukan kondisi khusus yang sulit dicapai' }
    ]
  },
  privilegesRequired: {
    title: 'Privileges Required (PR)',
    description: 'Metrik ini menggambarkan tingkat hak istimewa yang harus dimiliki penyerang sebelum mengeksploitasi kerentanan.',
    options: [
      { value: 'N', label: 'None', desc: 'Tidak memerlukan hak akses khusus' },
      { value: 'L', label: 'Low', desc: 'Memerlukan hak akses pengguna dasar' },
      { value: 'H', label: 'High', desc: 'Memerlukan hak akses administrator' }
    ]
  },
  userInteraction: {
    title: 'User Interaction (UI)',
    description: 'Metrik ini menangkap persyaratan bagi pengguna manusia untuk berpartisipasi dalam eksploitasi.',
    options: [
      { value: 'N', label: 'None', desc: 'Tidak memerlukan interaksi pengguna' },
      { value: 'R', label: 'Required', desc: 'Memerlukan tindakan dari pengguna' }
    ]
  },
  scope: {
    title: 'Scope (S)',
    description: 'Apakah serangan yang berhasil berdampak pada komponen selain komponen yang rentan?',
    options: [
      { value: 'U', label: 'Unchanged', desc: 'Dampak terbatas pada komponen yang rentan' },
      { value: 'C', label: 'Changed', desc: 'Dampak meluas ke komponen lain' }
    ]
  },
  confidentiality: {
    title: 'Confidentiality (C)',
    description: 'Metrik ini mengukur dampak terhadap kerahasiaan sumber daya informasi.',
    options: [
      { value: 'N', label: 'None', desc: 'Tidak ada dampak pada kerahasiaan' },
      { value: 'L', label: 'Low', desc: 'Ada kebocoran informasi terbatas' },
      { value: 'H', label: 'High', desc: 'Kebocoran informasi total' }
    ]
  },
  integrity: {
    title: 'Integrity (I)',
    description: 'Metrik ini mengukur dampak terhadap integritas dari kerentanan yang berhasil dieksploitasi.',
    options: [
      { value: 'N', label: 'None', desc: 'Tidak ada dampak pada integritas' },
      { value: 'L', label: 'Low', desc: 'Modifikasi data terbatas' },
      { value: 'H', label: 'High', desc: 'Modifikasi data total' }
    ]
  },
  availability: {
    title: 'Availability (A)',
    description: 'Metrik ini mengukur dampak terhadap ketersediaan komponen yang terdampak.',
    options: [
      { value: 'N', label: 'None', desc: 'Tidak ada dampak pada ketersediaan' },
      { value: 'L', label: 'Low', desc: 'Penurunan kinerja atau gangguan terbatas' },
      { value: 'H', label: 'High', desc: 'Kehilangan ketersediaan total' }
    ]
  }
}

// CVSS v3.1 calculation
const cvssScore = computed(() => {
  // Base score calculation weights
  const weights = {
    AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
    AC: { L: 0.77, H: 0.44 },
    PR: {
      U: { N: 0.85, L: 0.62, H: 0.27 },
      C: { N: 0.85, L: 0.68, H: 0.5 }
    },
    UI: { N: 0.85, R: 0.62 },
    C: { N: 0, L: 0.22, H: 0.56 },
    I: { N: 0, L: 0.22, H: 0.56 },
    A: { N: 0, L: 0.22, H: 0.56 }
  }

  const av = weights.AV[attackVector.value]
  const ac = weights.AC[attackComplexity.value]
  const pr = weights.PR[scope.value][privilegesRequired.value]
  const ui = weights.UI[userInteraction.value]
  const c = weights.C[confidentiality.value]
  const i = weights.I[integrity.value]
  const a = weights.A[availability.value]

  // Calculate ISS (Impact Sub Score)
  const iss = 1 - ((1 - c) * (1 - i) * (1 - a))

  // Calculate Impact
  let impact
  if (scope.value === 'U') {
    impact = 6.42 * iss
  } else {
    impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
  }

  // Calculate Exploitability
  const exploitability = 8.22 * av * ac * pr * ui

  // Calculate Base Score
  let baseScore
  if (impact <= 0) {
    baseScore = 0
  } else {
    if (scope.value === 'U') {
      baseScore = Math.min(impact + exploitability, 10)
    } else {
      baseScore = Math.min(1.08 * (impact + exploitability), 10)
    }
  }

  // Round up to 1 decimal
  return Math.ceil(baseScore * 10) / 10
})

const cvssString = computed(() => {
  return `CVSS:3.1/AV:${attackVector.value}/AC:${attackComplexity.value}/PR:${privilegesRequired.value}/UI:${userInteraction.value}/S:${scope.value}/C:${confidentiality.value}/I:${integrity.value}/A:${availability.value}`
})

const severityRating = computed(() => {
  const score = cvssScore.value
  if (score === 0) return { label: 'None', color: 'bg-gray-600', textColor: 'text-gray-300', border: 'border-gray-600' }
  if (score < 4.0) return { label: 'Low', color: 'bg-yellow-500', textColor: 'text-yellow-400', border: 'border-yellow-500' }
  if (score < 7.0) return { label: 'Medium', color: 'bg-orange-500', textColor: 'text-orange-400', border: 'border-orange-500' }
  if (score < 9.0) return { label: 'High', color: 'bg-red-500', textColor: 'text-red-400', border: 'border-red-500' }
  return { label: 'Critical', color: 'bg-purple-600', textColor: 'text-purple-400', border: 'border-purple-600' }
})

const copyToClipboard = async () => {
  try {
    await navigator.clipboard.writeText(cvssString.value)
    showCopyNotification.value = true
    setTimeout(() => {
      showCopyNotification.value = false
    }, 2000)
  } catch (err) {
    console.error('Failed to copy:', err)
  }
}
</script>

<template>
  <div class="min-h-screen bg-gradient-to-br from-gray-950 via-black to-gray-900 relative overflow-hidden">
    <!-- Header -->
    <div class="relative z-10 border-b border-gray-800/50 bg-black/60 backdrop-blur-md shadow-lg">
      <div class="max-w-7xl mx-auto px-4 py-6">
        <h1 class="text-3xl md:text-4xl font-bold text-white mb-2 tracking-tight">
          <span class="text-transparent bg-clip-text bg-gradient-to-r from-green-400 to-emerald-500">CVSS v3.1</span> Calculator
        </h1>
        <p class="text-gray-400 text-sm md:text-base">
          Common Vulnerability Scoring System - Base Score Calculator
        </p>
      </div>
    </div>

    <!-- Main Content: 2 Column Layout -->
    <div class="relative z-10 max-w-7xl mx-auto px-4 py-8">
      <div class="grid lg:grid-cols-3 gap-8">
        <!-- LEFT COLUMN: Metrics (2/3 width) -->
        <div class="lg:col-span-2 space-y-6">
          <!-- Exploitability Metrics -->
          <div>
            <h2 class="text-xl font-bold text-white mb-4 flex items-center gap-2 border-b border-green-500/30 pb-2">
              <i class="fas fa-bolt text-green-400"></i> 
              <span class="text-transparent bg-clip-text bg-gradient-to-r from-white to-gray-300">Exploitability Metrics</span>
            </h2>
            
            <div class="space-y-4">
              <!-- Attack Vector -->
              <div class="bg-gradient-to-br from-gray-900/80 to-gray-800/50 backdrop-blur-md rounded-xl p-5 border border-gray-700/50 hover:border-green-500/50 transition-all duration-300 shadow-xl">
                <h3 class="text-base font-semibold text-white mb-1">{{ metrics.attackVector.title }}</h3>
                <p class="text-gray-400 text-xs mb-3">{{ metrics.attackVector.description }}</p>
                <div class="grid grid-cols-2 md:grid-cols-4 gap-2">
                  <button
                    v-for="option in metrics.attackVector.options"
                    :key="option.value"
                    @click="attackVector = option.value"
                    :class="[
                      'p-2.5 rounded-lg border transition-all duration-300 text-left transform hover:scale-105',
                      attackVector === option.value
                        ? 'bg-gradient-to-br from-green-500 to-emerald-600 text-white border-green-400 shadow-lg shadow-green-500/50 font-bold'
                        : 'bg-gray-900/70 text-gray-300 border-gray-700 hover:border-green-500/50 hover:bg-gray-800/70'
                    ]"
                  >
                    <div class="font-bold text-sm">{{ option.label }}</div>
                    <div class="text-xs opacity-80">{{ option.desc }}</div>
                  </button>
                </div>
              </div>

              <!-- Attack Complexity -->
              <div class="bg-gradient-to-br from-gray-900/80 to-gray-800/50 backdrop-blur-md rounded-xl p-5 border border-gray-700/50 hover:border-green-500/50 transition-all duration-300 shadow-xl">
                <h3 class="text-base font-semibold text-white mb-1">{{ metrics.attackComplexity.title }}</h3>
                <p class="text-gray-400 text-xs mb-3">{{ metrics.attackComplexity.description }}</p>
                <div class="grid grid-cols-2 gap-2">
                  <button
                    v-for="option in metrics.attackComplexity.options"
                    :key="option.value"
                    @click="attackComplexity = option.value"
                    :class="[
                      'p-2.5 rounded-lg border transition-all duration-300 text-left transform hover:scale-105',
                      attackComplexity === option.value
                        ? 'bg-gradient-to-br from-green-500 to-emerald-600 text-white border-green-400 shadow-lg shadow-green-500/50 font-bold'
                        : 'bg-gray-900/70 text-gray-300 border-gray-700 hover:border-green-500/50 hover:bg-gray-800/70'
                    ]"
                  >
                    <div class="font-bold text-sm">{{ option.label }}</div>
                    <div class="text-xs opacity-80">{{ option.desc }}</div>
                  </button>
                </div>
              </div>

              <!-- Privileges Required -->
              <div class="bg-gradient-to-br from-gray-900/80 to-gray-800/50 backdrop-blur-md rounded-xl p-5 border border-gray-700/50 hover:border-green-500/50 transition-all duration-300 shadow-xl">
                <h3 class="text-base font-semibold text-white mb-1">{{ metrics.privilegesRequired.title }}</h3>
                <p class="text-gray-400 text-xs mb-3">{{ metrics.privilegesRequired.description }}</p>
                <div class="grid grid-cols-3 gap-2">
                  <button
                    v-for="option in metrics.privilegesRequired.options"
                    :key="option.value"
                    @click="privilegesRequired = option.value"
                    :class="[
                      'p-2.5 rounded-lg border transition-all duration-300 text-left transform hover:scale-105',
                      privilegesRequired === option.value
                        ? 'bg-gradient-to-br from-green-500 to-emerald-600 text-white border-green-400 shadow-lg shadow-green-500/50 font-bold'
                        : 'bg-gray-900/70 text-gray-300 border-gray-700 hover:border-green-500/50 hover:bg-gray-800/70'
                    ]"
                  >
                    <div class="font-bold text-sm">{{ option.label }}</div>
                    <div class="text-xs opacity-80">{{ option.desc }}</div>
                  </button>
                </div>
              </div>

              <!-- User Interaction -->
              <div class="bg-gradient-to-br from-gray-900/80 to-gray-800/50 backdrop-blur-md rounded-xl p-5 border border-gray-700/50 hover:border-green-500/50 transition-all duration-300 shadow-xl">
                <h3 class="text-base font-semibold text-white mb-1">{{ metrics.userInteraction.title }}</h3>
                <p class="text-gray-400 text-xs mb-3">{{ metrics.userInteraction.description }}</p>
                <div class="grid grid-cols-2 gap-2">
                  <button
                    v-for="option in metrics.userInteraction.options"
                    :key="option.value"
                    @click="userInteraction = option.value"
                    :class="[
                      'p-2.5 rounded-lg border transition-all duration-300 text-left transform hover:scale-105',
                      userInteraction === option.value
                        ? 'bg-gradient-to-br from-green-500 to-emerald-600 text-white border-green-400 shadow-lg shadow-green-500/50 font-bold'
                        : 'bg-gray-900/70 text-gray-300 border-gray-700 hover:border-green-500/50 hover:bg-gray-800/70'
                    ]"
                  >
                    <div class="font-bold text-sm">{{ option.label }}</div>
                    <div class="text-xs opacity-80">{{ option.desc }}</div>
                  </button>
                </div>
              </div>
            </div>
          </div>

          <!-- Scope -->
          <div>
            <h2 class="text-xl font-bold text-white mb-4 flex items-center gap-2 border-b border-green-500/30 pb-2">
              <i class="fas fa-crosshairs text-green-400"></i> 
              <span class="text-transparent bg-clip-text bg-gradient-to-r from-white to-gray-300">Scope</span>
            </h2>
            
            <div class="bg-gradient-to-br from-gray-900/80 to-gray-800/50 backdrop-blur-md rounded-xl p-5 border border-gray-700/50 hover:border-green-500/50 transition-all duration-300 shadow-xl">
              <h3 class="text-base font-semibold text-white mb-1">{{ metrics.scope.title }}</h3>
              <p class="text-gray-400 text-xs mb-3">{{ metrics.scope.description }}</p>
              <div class="grid grid-cols-2 gap-2">
                <button
                  v-for="option in metrics.scope.options"
                  :key="option.value"
                  @click="scope = option.value"
                  :class="[
                    'p-2.5 rounded-lg border transition-all duration-300 text-left transform hover:scale-105',
                    scope === option.value
                      ? 'bg-gradient-to-br from-green-500 to-emerald-600 text-white border-green-400 shadow-lg shadow-green-500/50 font-bold'
                      : 'bg-gray-900/70 text-gray-300 border-gray-700 hover:border-green-500/50 hover:bg-gray-800/70'
                  ]"
                >
                  <div class="font-bold text-sm">{{ option.label }}</div>
                  <div class="text-xs opacity-80">{{ option.desc }}</div>
                </button>
              </div>
            </div>
          </div>

          <!-- Impact Metrics -->
          <div>
            <h2 class="text-xl font-bold text-white mb-4 flex items-center gap-2 border-b border-green-500/30 pb-2">
              <i class="fas fa-exclamation-triangle text-green-400"></i> 
              <span class="text-transparent bg-clip-text bg-gradient-to-r from-white to-gray-300">Impact Metrics</span>
            </h2>
            
            <div class="space-y-4">
              <!-- Confidentiality -->
              <div class="bg-gradient-to-br from-gray-900/80 to-gray-800/50 backdrop-blur-md rounded-xl p-5 border border-gray-700/50 hover:border-green-500/50 transition-all duration-300 shadow-xl">
                <h3 class="text-base font-semibold text-white mb-1">{{ metrics.confidentiality.title }}</h3>
                <p class="text-gray-400 text-xs mb-3">{{ metrics.confidentiality.description }}</p>
                <div class="grid grid-cols-3 gap-2">
                  <button
                    v-for="option in metrics.confidentiality.options"
                    :key="option.value"
                    @click="confidentiality = option.value"
                    :class="[
                      'p-2.5 rounded-lg border transition-all duration-300 text-left transform hover:scale-105',
                      confidentiality === option.value
                        ? 'bg-gradient-to-br from-green-500 to-emerald-600 text-white border-green-400 shadow-lg shadow-green-500/50 font-bold'
                        : 'bg-gray-900/70 text-gray-300 border-gray-700 hover:border-green-500/50 hover:bg-gray-800/70'
                    ]"
                  >
                    <div class="font-bold text-sm">{{ option.label }}</div>
                    <div class="text-xs opacity-80">{{ option.desc }}</div>
                  </button>
                </div>
              </div>

              <!-- Integrity -->
              <div class="bg-gradient-to-br from-gray-900/80 to-gray-800/50 backdrop-blur-md rounded-xl p-5 border border-gray-700/50 hover:border-green-500/50 transition-all duration-300 shadow-xl">
                <h3 class="text-base font-semibold text-white mb-1">{{ metrics.integrity.title }}</h3>
                <p class="text-gray-400 text-xs mb-3">{{ metrics.integrity.description }}</p>
                <div class="grid grid-cols-3 gap-2">
                  <button
                    v-for="option in metrics.integrity.options"
                    :key="option.value"
                    @click="integrity = option.value"
                    :class="[
                      'p-2.5 rounded-lg border transition-all duration-300 text-left transform hover:scale-105',
                      integrity === option.value
                        ? 'bg-gradient-to-br from-green-500 to-emerald-600 text-white border-green-400 shadow-lg shadow-green-500/50 font-bold'
                        : 'bg-gray-900/70 text-gray-300 border-gray-700 hover:border-green-500/50 hover:bg-gray-800/70'
                    ]"
                  >
                    <div class="font-bold text-sm">{{ option.label }}</div>
                    <div class="text-xs opacity-80">{{ option.desc }}</div>
                  </button>
                </div>
              </div>

              <!-- Availability -->
              <div class="bg-gradient-to-br from-gray-900/80 to-gray-800/50 backdrop-blur-md rounded-xl p-5 border border-gray-700/50 hover:border-green-500/50 transition-all duration-300 shadow-xl">
                <h3 class="text-base font-semibold text-white mb-1">{{ metrics.availability.title }}</h3>
                <p class="text-gray-400 text-xs mb-3">{{ metrics.availability.description }}</p>
                <div class="grid grid-cols-3 gap-2">
                  <button
                    v-for="option in metrics.availability.options"
                    :key="option.value"
                    @click="availability = option.value"
                    :class="[
                      'p-2.5 rounded-lg border transition-all duration-300 text-left transform hover:scale-105',
                      availability === option.value
                        ? 'bg-gradient-to-br from-green-500 to-emerald-600 text-white border-green-400 shadow-lg shadow-green-500/50 font-bold'
                        : 'bg-gray-900/70 text-gray-300 border-gray-700 hover:border-green-500/50 hover:bg-gray-800/70'
                    ]"
                  >
                    <div class="font-bold text-sm">{{ option.label }}</div>
                    <div class="text-xs opacity-80">{{ option.desc }}</div>
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- RIGHT COLUMN: Score Display (1/3 width, sticky) -->
        <div class="lg:col-span-1">
          <div class="sticky top-4 space-y-4">
            <!-- Score Card -->
            <div class="bg-gradient-to-br from-gray-900/90 to-gray-800/70 backdrop-blur-md rounded-xl p-6 border border-green-500/30 shadow-2xl shadow-green-500/10">
              <div class="text-center">
                <div class="text-gray-400 text-xs uppercase tracking-wider mb-2">Base Score</div>
                <div class="text-7xl font-bold text-transparent bg-clip-text bg-gradient-to-br from-white via-green-100 to-green-300 mb-4 font-mono">
                  {{ cvssScore.toFixed(1) }}
                </div>
                <div class="inline-flex items-center gap-2">
                  <span :class="[severityRating.color, 'px-5 py-2.5 rounded-lg text-white font-bold text-sm shadow-lg']">
                    {{ severityRating.label }}
                  </span>
                </div>
              </div>
            </div>

            <!-- CVSS String Card -->
            <div class="bg-gradient-to-br from-gray-900/90 to-gray-800/70 backdrop-blur-md rounded-xl p-5 border border-green-500/30 shadow-2xl shadow-green-500/10">
              <div class="text-gray-400 text-xs uppercase tracking-wider mb-3 flex items-center gap-2">
                <i class="fas fa-code"></i> CVSS Vector String
              </div>
              <div class="bg-black/60 rounded-lg p-3 mb-4 border border-green-500/20">
                <code class="text-green-400 font-mono text-xs break-all block">
                  {{ cvssString }}
                </code>
              </div>
              <button
                @click="copyToClipboard"
                class="w-full bg-gradient-to-r from-green-500 to-emerald-600 hover:from-green-600 hover:to-emerald-700 text-white px-4 py-3 rounded-lg font-bold transition-all duration-300 transform hover:scale-105 text-sm shadow-lg shadow-green-500/50"
              >
                <i class="fas fa-copy mr-2"></i>Copy String
              </button>
              
              <!-- Copy Notification -->
              <transition
                enter-active-class="transition ease-out duration-300"
                enter-from-class="opacity-0 transform translate-y-2"
                enter-to-class="opacity-100 transform translate-y-0"
                leave-active-class="transition ease-in duration-200"
                leave-from-class="opacity-100 transform translate-y-0"
                leave-to-class="opacity-0 transform translate-y-2"
              >
                <div v-if="showCopyNotification" class="mt-3 text-green-400 text-xs font-semibold text-center flex items-center justify-center gap-2">
                  <i class="fas fa-check-circle"></i> String berhasil di-copy!
                </div>
              </transition>
            </div>

            <!-- Info Card -->
            <div class="bg-gradient-to-br from-gray-900/70 to-gray-800/50 backdrop-blur-md rounded-xl p-4 border border-gray-700/50">
              <div class="text-gray-400 text-xs">
                <p class="mb-3 flex items-center gap-2"><i class="fas fa-info-circle text-green-400"></i><strong class="text-white">Severity Ratings:</strong></p>
                <div class="space-y-2">
                  <div class="flex items-center gap-2">
                    <div class="w-3 h-3 rounded-full bg-gray-600"></div>
                    <span>None: 0.0</span>
                  </div>
                  <div class="flex items-center gap-2">
                    <div class="w-3 h-3 rounded-full bg-yellow-500"></div>
                    <span>Low: 0.1 - 3.9</span>
                  </div>
                  <div class="flex items-center gap-2">
                    <div class="w-3 h-3 rounded-full bg-orange-500"></div>
                    <span>Medium: 4.0 - 6.9</span>
                  </div>
                  <div class="flex items-center gap-2">
                    <div class="w-3 h-3 rounded-full bg-red-500"></div>
                    <span>High: 7.0 - 8.9</span>
                  </div>
                  <div class="flex items-center gap-2">
                    <div class="w-3 h-3 rounded-full bg-purple-600"></div>
                    <span>Critical: 9.0 - 10.0</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Footer -->
    <div class="relative z-10 text-center text-gray-400 text-sm py-8 border-t border-gray-800/50 bg-black/40 backdrop-blur-sm">
      <p class="mb-2">
        <i class="far fa-copyright"></i> {{ new Date().getFullYear() }} CVSS v3.1 Calculator - Sistem Penilaian Kerentanan Umum
      </p>
      <p class="flex items-center justify-center gap-2 flex-wrap">
        <span>Dibuat oleh <strong class="text-green-400">Agil Jibrin</strong></span>
        <span class="text-gray-600">|</span>
        <a href="https://github.com/fuureya" target="_blank" rel="noopener noreferrer" class="text-gray-400 hover:text-green-400 transition-colors duration-300 flex items-center gap-1">
          <i class="fab fa-github"></i> github.com/fuureya
        </a>
        <span class="text-gray-600">|</span>
        <a href="https://medium.com/@fuureya" target="_blank" rel="noopener noreferrer" class="text-gray-400 hover:text-green-400 transition-colors duration-300 flex items-center gap-1">
          <i class="fab fa-medium"></i> medium.com/@fuureya
        </a>
      </p>
    </div>
  </div>
</template>


