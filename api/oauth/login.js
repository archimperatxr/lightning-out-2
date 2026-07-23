import { getEnv, handleLogin } from '../../server/salesforce.js'

export default function handler(req, res) {
  return handleLogin(req, res, getEnv(process.env))
}
