import { createContext, useContext } from 'react'
import type { Permission, WhoAmI } from './api'

export type Can = (p: Permission) => boolean

/** Older servers send no `admin`: there, everyone but role `user` can do everything. */
export const isAdmin = (who: WhoAmI): boolean => who.admin ?? who.user?.role !== 'user'

/** What the signed-in person or token may do. */
export function canOf(who: WhoAmI): Can {
  if (isAdmin(who)) return () => true
  const has = new Set(who.permissions)
  return (p) => has.has(p)
}

/** The server checks every call; this only decides what the panel shows. */
export const CanContext = createContext<Can>(() => false)
export const useCan = () => useContext(CanContext)
