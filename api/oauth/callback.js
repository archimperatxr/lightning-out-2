import { getEnv, handleCallback } from '../../server/salesforce.js'

export default function handler(req, res) {
  return handleCallback(req, res, getEnv(process.env))
}
