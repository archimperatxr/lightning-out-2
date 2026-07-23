import { getEnv, handleSession } from '../server/salesforce.js'

export default function handler(req, res) {
  return handleSession(req, res, getEnv(process.env))
}
