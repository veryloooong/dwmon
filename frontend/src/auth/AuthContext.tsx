import { useQueryClient } from "@tanstack/react-query"
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react"

import { ApiError, apiFetch, getStoredToken, registerUnauthorizedHandler, setStoredToken } from "../api/client"
import type { TokenResponse, UserOut } from "../api/types"

interface AuthContextValue {
  user: UserOut | null
  isLoading: boolean
  canReveal: boolean
  canTriage: boolean
  isAdmin: boolean
  login: (username: string, password: string) => Promise<void>
  logout: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [user, setUser] = useState<UserOut | null>(null)
  const [isLoading, setIsLoading] = useState<boolean>(Boolean(getStoredToken()))

  const expireSession = useCallback(() => {
    setStoredToken(null)
    queryClient.clear()
    setUser(null)
    setIsLoading(false)
  }, [queryClient])

  useEffect(() => {
    registerUnauthorizedHandler(expireSession)
    return () => registerUnauthorizedHandler(null)
  }, [expireSession])

  const loadMe = useCallback(async () => {
    const token = getStoredToken()
    if (!token) {
      setUser(null)
      setIsLoading(false)
      return
    }
    try {
      const me = await apiFetch<UserOut>("/auth/me")
      setUser(me)
    } catch {
      setStoredToken(null)
      queryClient.clear()
      setUser(null)
    } finally {
      setIsLoading(false)
    }
  }, [queryClient])

  useEffect(() => {
    void loadMe()
  }, [loadMe])

  const login = useCallback(
    async (username: string, password: string) => {
      const tok = await apiFetch<TokenResponse>("/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      })
      queryClient.clear()
      setStoredToken(tok.access_token)
      const me = await apiFetch<UserOut>("/auth/me")
      setUser(me)
    },
    [queryClient],
  )

  const logout = useCallback(async () => {
    const token = getStoredToken()
    if (token) {
      try {
        await apiFetch<void>("/auth/logout", {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
          keepalive: true,
        })
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 401)) {
          throw new Error("Sign-out failed")
        }
      }
    }
    if (getStoredToken() === token) {
      setStoredToken(null)
      queryClient.clear()
      setUser(null)
    }
  }, [queryClient])

  const canReveal = user?.role === "admin" || user?.role === "analyst"
  const canTriage = canReveal
  const isAdmin = user?.role === "admin"

  return (
    <AuthContext.Provider value={{ user, isLoading, canReveal, canTriage, isAdmin, login, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider")
  return ctx
}
