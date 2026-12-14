export type CloudTrailRecord = {
  eventTime?: string
  eventName?: string
  eventSource?: string
  awsRegion?: string
  sourceIPAddress?: string
  userIdentity?: { userName?: string; principalId?: string; arn?: string; type?: string; [key: string]: unknown }
  errorCode?: string
  errorMessage?: string
  requestParameters?: Record<string, unknown>
  [key: string]: unknown
}

export type RiskLevel = 'Low' | 'Medium' | 'High'

export type AnalysisEvent = {
  id: string
  time: string
  actor: string
  event: string
  service: string
  sourceIp: string
  region: string
  score: number
  anomalyScore: number
  reconstructionError: number
  risk: RiskLevel
  reasons: string[]
  raw: Record<string, unknown>
}

export type AnalysisSummary = {
  algorithm: string
  trainingRows: number
  baselineRows: number
  baselineSource: 'likely-normal activity' | 'full uploaded window'
  epochs: number
  finalLoss: number
  confidence: 'Limited' | 'Developing' | 'Established'
  notes: string[]
}

export type AnalysisResult = {
  events: AnalysisEvent[]
  model: AnalysisSummary
}

const FEATURE_COUNT = 11
const LATENT_SIZE = 3
const EPOCHS = 18
const BATCH_SIZE = 16
const MAX_TRAINING_ROWS = 1800
const HIGH_SIGNAL_EVENT = /DeleteTrail|StopLogging|PutBucketPolicy|PutRolePolicy|CreateAccessKey|CreateLoginProfile|Attach.*Policy|Put.*Policy|GetSecretValue|Decrypt|Delete.*|UpdateAssumeRolePolicy/i
const WRITE_EVENT = /^(Put|Create|Update|Delete|Attach|Detach|Authorize|Revoke|Terminate|Stop|Disable|Set)/i

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function readText(value: unknown, maxLength = 240) {
  return typeof value === 'string' ? value.trim().slice(0, maxLength) : ''
}

export function cleanCloudTrailRecords(value: unknown): CloudTrailRecord[] {
  const source = Array.isArray(value)
    ? value
    : isObject(value) && Array.isArray(value.Records)
      ? value.Records
      : isObject(value) && Array.isArray(value.records)
        ? value.records
        : []

  return source.flatMap((item) => {
    if (!isObject(item)) return []
    const eventName = readText(item.eventName)
    if (!eventName) return []
    const identity = isObject(item.userIdentity) ? item.userIdentity : {}
    const requestParameters = isObject(item.requestParameters) ? item.requestParameters : undefined
    return [{
      ...item,
      eventName,
      eventTime: readText(item.eventTime, 80) || undefined,
      eventSource: readText(item.eventSource, 160) || undefined,
      awsRegion: readText(item.awsRegion, 80) || undefined,
      sourceIPAddress: readText(item.sourceIPAddress, 80) || undefined,
      errorCode: readText(item.errorCode, 160) || undefined,
      errorMessage: readText(item.errorMessage, 500) || undefined,
      userIdentity: {
        ...identity,
        userName: readText(identity.userName, 180) || undefined,
        principalId: readText(identity.principalId, 240) || undefined,
        arn: readText(identity.arn, 500) || undefined,
        type: readText(identity.type, 80) || undefined,
      },
      requestParameters,
    }]
  })
}

function percentile(values: number[], fraction: number) {
  if (!values.length) return 0
  const sorted = [...values].sort((a, b) => a - b)
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil(fraction * sorted.length) - 1))
  return sorted[index]
}

function randomGenerator(seed: number) {
  let state = seed >>> 0
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0
    return state / 4294967296
  }
}

function createMatrix(rows: number, columns: number, random: () => number, scale = 0.06) {
  return Array.from({ length: rows }, () => Array.from({ length: columns }, () => (random() * 2 - 1) * scale))
}

function zeroMatrix(rows: number, columns: number) {
  return Array.from({ length: rows }, () => Array.from({ length: columns }, () => 0))
}

function zeroVector(size: number) {
  return Array.from({ length: size }, () => 0)
}

type VaeParameters = {
  meanWeights: number[][]
  logVarianceWeights: number[][]
  decoderWeights: number[][]
  meanBias: number[]
  logVarianceBias: number[]
  decoderBias: number[]
}

type VaeGradient = VaeParameters

function createVae(random: () => number): VaeParameters {
  return {
    meanWeights: createMatrix(FEATURE_COUNT, LATENT_SIZE, random),
    logVarianceWeights: createMatrix(FEATURE_COUNT, LATENT_SIZE, random, 0.01),
    decoderWeights: createMatrix(LATENT_SIZE, FEATURE_COUNT, random),
    meanBias: zeroVector(LATENT_SIZE),
    logVarianceBias: zeroVector(LATENT_SIZE),
    decoderBias: zeroVector(FEATURE_COUNT),
  }
}

function createGradient(): VaeGradient {
  return {
    meanWeights: zeroMatrix(FEATURE_COUNT, LATENT_SIZE),
    logVarianceWeights: zeroMatrix(FEATURE_COUNT, LATENT_SIZE),
    decoderWeights: zeroMatrix(LATENT_SIZE, FEATURE_COUNT),
    meanBias: zeroVector(LATENT_SIZE),
    logVarianceBias: zeroVector(LATENT_SIZE),
    decoderBias: zeroVector(FEATURE_COUNT),
  }
}

function addGradient(target: VaeGradient, source: VaeGradient) {
  for (const key of ['meanWeights', 'logVarianceWeights', 'decoderWeights'] as const) {
    for (let row = 0; row < target[key].length; row += 1) {
      for (let column = 0; column < target[key][row].length; column += 1) target[key][row][column] += source[key][row][column]
    }
  }
  for (const key of ['meanBias', 'logVarianceBias', 'decoderBias'] as const) {
    for (let index = 0; index < target[key].length; index += 1) target[key][index] += source[key][index]
  }
}

function updateParameters(parameters: VaeParameters, gradient: VaeGradient, batchCount: number) {
  const learningRate = 0.018
  let normSquared = 0
  for (const key of ['meanWeights', 'logVarianceWeights', 'decoderWeights'] as const) {
    for (const row of gradient[key]) for (const value of row) normSquared += (value / batchCount) ** 2
  }
  for (const key of ['meanBias', 'logVarianceBias', 'decoderBias'] as const) {
    for (const value of gradient[key]) normSquared += (value / batchCount) ** 2
  }
  const scale = Math.min(1, 4 / (Math.sqrt(normSquared) || 1))
  for (const key of ['meanWeights', 'logVarianceWeights', 'decoderWeights'] as const) {
    for (let row = 0; row < parameters[key].length; row += 1) {
      for (let column = 0; column < parameters[key][row].length; column += 1) {
        parameters[key][row][column] -= learningRate * gradient[key][row][column] / batchCount * scale
      }
    }
  }
  for (const key of ['meanBias', 'logVarianceBias', 'decoderBias'] as const) {
    for (let index = 0; index < parameters[key].length; index += 1) {
      parameters[key][index] -= learningRate * gradient[key][index] / batchCount * scale
    }
  }
}

function trainStep(input: number[], parameters: VaeParameters, random: () => number) {
  const mean = zeroVector(LATENT_SIZE)
  const logVariance = zeroVector(LATENT_SIZE)
  for (let latent = 0; latent < LATENT_SIZE; latent += 1) {
    for (let feature = 0; feature < FEATURE_COUNT; feature += 1) {
      mean[latent] += input[feature] * parameters.meanWeights[feature][latent]
      logVariance[latent] += input[feature] * parameters.logVarianceWeights[feature][latent]
    }
    mean[latent] += parameters.meanBias[latent]
    logVariance[latent] = Math.max(-4, Math.min(2, logVariance[latent] + parameters.logVarianceBias[latent]))
  }

  const epsilon = zeroVector(LATENT_SIZE)
  const latentVector = zeroVector(LATENT_SIZE)
  for (let index = 0; index < LATENT_SIZE; index += 1) {
    epsilon[index] = random() * 2 - 1
    latentVector[index] = mean[index] + epsilon[index] * Math.exp(logVariance[index] / 2)
  }

  const reconstruction = zeroVector(FEATURE_COUNT)
  for (let feature = 0; feature < FEATURE_COUNT; feature += 1) {
    reconstruction[feature] = parameters.decoderBias[feature]
    for (let latent = 0; latent < LATENT_SIZE; latent += 1) reconstruction[feature] += latentVector[latent] * parameters.decoderWeights[latent][feature]
  }

  const gradient = createGradient()
  const reconstructionGradient = zeroVector(FEATURE_COUNT)
  let reconstructionLoss = 0
  for (let feature = 0; feature < FEATURE_COUNT; feature += 1) {
    const difference = reconstruction[feature] - input[feature]
    reconstructionLoss += 0.5 * difference * difference
    reconstructionGradient[feature] = difference
    gradient.decoderBias[feature] = difference
    for (let latent = 0; latent < LATENT_SIZE; latent += 1) gradient.decoderWeights[latent][feature] = latentVector[latent] * difference
  }

  const latentGradient = zeroVector(LATENT_SIZE)
  for (let latent = 0; latent < LATENT_SIZE; latent += 1) {
    for (let feature = 0; feature < FEATURE_COUNT; feature += 1) latentGradient[latent] += reconstructionGradient[feature] * parameters.decoderWeights[latent][feature]
  }
  let klLoss = 0
  for (let latent = 0; latent < LATENT_SIZE; latent += 1) {
    const variance = Math.exp(logVariance[latent])
    klLoss += 0.5 * (mean[latent] ** 2 + variance - 1 - logVariance[latent])
    const meanGradient = latentGradient[latent] + mean[latent]
    const varianceGradient = latentGradient[latent] * epsilon[latent] * Math.exp(logVariance[latent] / 2) + 0.5 * (variance - 1)
    gradient.meanBias[latent] = meanGradient
    gradient.logVarianceBias[latent] = varianceGradient
    for (let feature = 0; feature < FEATURE_COUNT; feature += 1) {
      gradient.meanWeights[feature][latent] = input[feature] * meanGradient
      gradient.logVarianceWeights[feature][latent] = input[feature] * varianceGradient
    }
  }
  return { gradient, loss: reconstructionLoss + klLoss }
}

function reconstruct(input: number[], parameters: VaeParameters) {
  const mean = zeroVector(LATENT_SIZE)
  for (let latent = 0; latent < LATENT_SIZE; latent += 1) {
    mean[latent] = parameters.meanBias[latent]
    for (let feature = 0; feature < FEATURE_COUNT; feature += 1) mean[latent] += input[feature] * parameters.meanWeights[feature][latent]
  }
  const output = zeroVector(FEATURE_COUNT)
  let error = 0
  for (let feature = 0; feature < FEATURE_COUNT; feature += 1) {
    output[feature] = parameters.decoderBias[feature]
    for (let latent = 0; latent < LATENT_SIZE; latent += 1) output[feature] += mean[latent] * parameters.decoderWeights[latent][feature]
    error += (input[feature] - output[feature]) ** 2
  }
  return error / FEATURE_COUNT
}

function makeFeatureRows(records: CloudTrailRecord[]) {
  const actorCounts = new Map<string, number>()
  const eventCounts = new Map<string, number>()
  const serviceCounts = new Map<string, number>()
  const ipCounts = new Map<string, number>()
  const actors = records.map((record) => readText(record.userIdentity?.userName) || readText(record.userIdentity?.principalId) || readText(record.userIdentity?.arn) || 'Unknown principal')
  const events = records.map((record) => readText(record.eventName))
  const services = records.map((record) => readText(record.eventSource).replace('.amazonaws.com', '') || 'aws')
  const ips = records.map((record) => readText(record.sourceIPAddress) || 'Unavailable')
  for (let index = 0; index < records.length; index += 1) {
    actorCounts.set(actors[index], (actorCounts.get(actors[index]) ?? 0) + 1)
    eventCounts.set(events[index], (eventCounts.get(events[index]) ?? 0) + 1)
    serviceCounts.set(services[index], (serviceCounts.get(services[index]) ?? 0) + 1)
    ipCounts.set(ips[index], (ipCounts.get(ips[index]) ?? 0) + 1)
  }

  return records.map((record, index) => {
    const timestamp = readText(record.eventTime) ? new Date(readText(record.eventTime)) : null
    const validTimestamp = timestamp && !Number.isNaN(timestamp.getTime()) ? timestamp : null
    const hour = validTimestamp ? validTimestamp.getUTCHours() + validTimestamp.getUTCMinutes() / 60 : 12
    const event = events[index]
    const isSensitive = HIGH_SIGNAL_EVENT.test(event)
    const isOffHours = hour < 6 || hour >= 22
    const isError = Boolean(readText(record.errorCode) || readText(record.errorMessage))
    const identityType = readText(record.userIdentity?.type)
    const feature = [
      Math.log1p(actorCounts.get(actors[index]) ?? 0) / Math.log1p(records.length),
      Math.log1p(eventCounts.get(event) ?? 0) / Math.log1p(records.length),
      Math.log1p(serviceCounts.get(services[index]) ?? 0) / Math.log1p(records.length),
      Math.sin((hour / 24) * Math.PI * 2),
      Math.cos((hour / 24) * Math.PI * 2),
      Math.log1p(ipCounts.get(ips[index]) ?? 0) / Math.log1p(records.length),
      isError ? 1 : 0,
      isSensitive ? 1 : 0,
      WRITE_EVENT.test(event) ? 1 : 0,
      isOffHours ? 1 : 0,
      identityType.toLowerCase() === 'root' ? 1 : 0,
    ]
    return { feature, actor: actors[index], event, service: services[index], ip: ips[index], isSensitive, isOffHours, isError, isRoot: identityType.toLowerCase() === 'root', timestamp: validTimestamp }
  })
}

export function analyzeCloudTrail(input: unknown): AnalysisResult {
  const records = cleanCloudTrailRecords(input)
  if (!records.length) throw new Error('No valid CloudTrail records with an eventName were found.')
  if (records.length > 10_000) throw new Error('This MVP accepts up to 10,000 events per analysis.')

  const featureRows = makeFeatureRows(records)
  const likelyNormalIndexes = featureRows.flatMap((row, index) => !row.isSensitive && !row.isOffHours && !row.isError && !row.isRoot ? [index] : [])
  const useLikelyNormal = likelyNormalIndexes.length >= 8
  const baselineIndexes = useLikelyNormal ? likelyNormalIndexes : featureRows.map((_, index) => index)
  const sampledIndexes = baselineIndexes.length > MAX_TRAINING_ROWS
    ? Array.from({ length: MAX_TRAINING_ROWS }, (_, index) => baselineIndexes[Math.floor(index * baselineIndexes.length / MAX_TRAINING_ROWS)])
    : baselineIndexes
  const trainingRows = sampledIndexes.map((index) => featureRows[index].feature)

  const means = zeroVector(FEATURE_COUNT)
  const deviations = zeroVector(FEATURE_COUNT)
  for (const row of trainingRows) for (let feature = 0; feature < FEATURE_COUNT; feature += 1) means[feature] += row[feature] / trainingRows.length
  for (const row of trainingRows) for (let feature = 0; feature < FEATURE_COUNT; feature += 1) deviations[feature] += (row[feature] - means[feature]) ** 2 / trainingRows.length
  for (let feature = 0; feature < FEATURE_COUNT; feature += 1) deviations[feature] = Math.sqrt(deviations[feature]) || 1

  const standardized = featureRows.map(({ feature }) => feature.map((value, index) => Math.max(-5, Math.min(5, (value - means[index]) / deviations[index]))))
  const trainingInputs = sampledIndexes.map((index) => standardized[index])
  const random = randomGenerator(19790317 + records.length)
  const parameters = createVae(random)
  let finalLoss = 0

  for (let epoch = 0; epoch < EPOCHS; epoch += 1) {
    const order = Array.from({ length: trainingInputs.length }, (_, index) => index)
    for (let index = order.length - 1; index > 0; index -= 1) {
      const swap = Math.floor(random() * (index + 1))
      ;[order[index], order[swap]] = [order[swap], order[index]]
    }
    let pending = createGradient()
    let pendingCount = 0
    let epochLoss = 0
    for (const rowIndex of order) {
      const result = trainStep(trainingInputs[rowIndex], parameters, random)
      addGradient(pending, result.gradient)
      pendingCount += 1
      epochLoss += result.loss
      if (pendingCount === BATCH_SIZE) {
        updateParameters(parameters, pending, pendingCount)
        pending = createGradient()
        pendingCount = 0
      }
    }
    if (pendingCount) updateParameters(parameters, pending, pendingCount)
    finalLoss = epochLoss / trainingInputs.length
  }

  const reconstructionErrors = standardized.map((row) => reconstruct(row, parameters))
  const baselineErrors = sampledIndexes.map((index) => reconstructionErrors[index])
  const medianError = percentile(baselineErrors, 0.5)
  const p95Error = percentile(baselineErrors, 0.95)
  const errorSpan = Math.max(p95Error - medianError, medianError * 0.15, 0.0001)
  const eventCounts = new Map<string, number>()
  const actorEventCounts = new Map<string, number>()
  const sourceIpCounts = new Map<string, number>()
  for (const row of featureRows) {
    eventCounts.set(row.event, (eventCounts.get(row.event) ?? 0) + 1)
    const key = `${row.actor}\u0000${row.event}`
    actorEventCounts.set(key, (actorEventCounts.get(key) ?? 0) + 1)
    sourceIpCounts.set(row.ip, (sourceIpCounts.get(row.ip) ?? 0) + 1)
  }

  const analyzedEvents: AnalysisEvent[] = featureRows.map((row, index) => {
    const reconstructionError = reconstructionErrors[index]
    const baselineConfidence = baselineIndexes.length >= 100 ? 1 : baselineIndexes.length >= 30 ? 0.7 : 0.35
    const anomalyScore = Math.round(Math.max(0, Math.min(70, ((reconstructionError - medianError) / errorSpan) * 70)) * baselineConfidence)
    const reasons: string[] = []
    let score = anomalyScore
    if (reconstructionError > p95Error && reconstructionError > medianError) reasons.push('VAE reconstruction error is above the learned baseline')
    if (row.isSensitive) { score += 32; reasons.push('Sensitive or privileged API action') }
    if (row.isError) { score += 24; reasons.push('API request returned an error') }
    if (row.isOffHours) { score += 18; reasons.push('Activity occurred outside core hours (UTC)') }
    if ((eventCounts.get(row.event) ?? 0) === 1 && records.length > 3) { score += 12; reasons.push('Event type is rare in this uploaded window') }
    if ((sourceIpCounts.get(row.ip) ?? 0) === 1 && records.length > 5) { score += 8; reasons.push('Source IP appears only once in this window') }
    if (row.isRoot) { score += 16; reasons.push('Root identity used an API action') }
    score = Math.min(100, score)
    const risk: RiskLevel = score >= 65 ? 'High' : score >= 35 ? 'Medium' : 'Low'
    const key = `${row.actor}\u0000${row.event}`
    if (!reasons.length) reasons.push((actorEventCounts.get(key) ?? 0) > 1 ? 'No high-signal indicators observed' : 'No material deviation from this upload baseline')
    const rawTime = readText(records[index].eventTime, 80)
    const date = rawTime ? new Date(rawTime) : null
    const time = date && !Number.isNaN(date.getTime()) ? date.toISOString() : 'Unknown time'
    return {
      id: `${time}-${index}`,
      time,
      actor: row.actor,
      event: row.event,
      service: row.service,
      sourceIp: row.ip,
      region: readText(records[index].awsRegion, 80) || 'Unknown region',
      score,
      anomalyScore,
      reconstructionError: Number(reconstructionError.toFixed(6)),
      risk,
      reasons,
      raw: records[index] as Record<string, unknown>,
    }
  }).sort((a, b) => b.score - a.score || b.time.localeCompare(a.time))

  const notes: string[] = []
  if (records.length < 30) notes.push('Small log windows provide a limited behavioral baseline; investigate findings in context.')
  if (!useLikelyNormal) notes.push('Fewer than eight likely-normal events were available, so the VAE trained on the full uploaded window.')
  if (baselineIndexes.length > MAX_TRAINING_ROWS) notes.push(`Training used a representative sample of ${MAX_TRAINING_ROWS.toLocaleString()} baseline events.`)
  notes.push('Risk scores combine VAE reconstruction error with explicit CloudTrail policy signals; they are triage aids, not proof of malicious activity.')

  return {
    events: analyzedEvents,
    model: {
      algorithm: 'Variational autoencoder (Gaussian latent, linear decoder)',
      trainingRows: trainingInputs.length,
      baselineRows: baselineIndexes.length,
      baselineSource: useLikelyNormal ? 'likely-normal activity' : 'full uploaded window',
      epochs: EPOCHS,
      finalLoss: Number(finalLoss.toFixed(4)),
      confidence: baselineIndexes.length >= 200 ? 'Established' : baselineIndexes.length >= 30 ? 'Developing' : 'Limited',
      notes,
    },
  }
}
