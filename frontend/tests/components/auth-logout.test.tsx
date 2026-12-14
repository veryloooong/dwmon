import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, cleanup, render, screen, waitFor } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"

import { apiClient, setStoredToken } from "../../src/api/client"
import { AuthProvider, useAuth } from "../../src/auth/AuthContext"

function Harness() {
  const { user, logout } = useAuth()
  return (
    <div>
      <span data-testid="user">{user ? user.username : "signed-out"}</span>
      <button onClick={() => void logout()}>Sign out</button>
    </div>
  )
}

afterEach(() => {
  cleanup()
  setStoredToken(null)
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe("AuthProvider logout", () => {
  it("clears the React Query cache on sign-out", async () => {
    setStoredToken("synthetic-jwt-token")
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
      if (url.endsWith("/auth/me")) {
        return new Response(
          JSON.stringify({ id: "u-1", username: "admin", role: "admin", active: true }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      return new Response(null, { status: 404 })
    })
    vi.spyOn(apiClient, "POST").mockResolvedValue({
      response: new Response(null, { status: 204 }),
    } as never)

    const queryClient = new QueryClient()
    queryClient.setQueryData(["assistant", "settings"], {
      endpoint_url: "https://provider.example/v1/chat/completions",
      model: "synthetic-model",
      key_configured: true,
    })

    render(
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <Harness />
        </AuthProvider>
      </QueryClientProvider>,
    )

    await waitFor(() => expect(screen.getByTestId("user").textContent).toBe("admin"))
    expect(queryClient.getQueryData(["assistant", "settings"])).toBeDefined()

    await act(async () => {
      screen.getByRole("button", { name: "Sign out" }).click()
    })

    await waitFor(() => expect(screen.getByTestId("user").textContent).toBe("signed-out"))
    expect(queryClient.getQueryData(["assistant", "settings"])).toBeUndefined()
  })
})
