import { apiClient } from "../../src/api/client"

export async function findOne(findingId: string) {
  const { data, error } = await apiClient.GET("/api/v1/findings/{finding_id}", {
    params: { path: { finding_id: findingId } },
  })
  if (error || !data) return undefined
  const id: string = data.id
  // @ts-expect-error The redacted response schema has no plaintext password.
  void data.password
  return id
}

export async function updateStatus(findingId: string) {
  return apiClient.PATCH("/api/v1/findings/{finding_id}", {
    params: { path: { finding_id: findingId } },
    body: { verification_status: "verified_invalid" },
  })
}

export async function rejectInvalidCalls() {
  // @ts-expect-error The client rejects routes that are absent from the generated paths.
  await apiClient.GET("/api/v1/findingss")
  // @ts-expect-error The required finding ID cannot be omitted.
  await apiClient.GET("/api/v1/findings/{finding_id}")
  // @ts-expect-error Numeric query parameters must be numbers before serialization.
  await apiClient.GET("/api/v1/findings", { params: { query: { limit: "25" } } })
  // @ts-expect-error DELETE requires a body carrying the soft-delete reason.
  await apiClient.DELETE("/api/v1/findings/{finding_id}", { params: { path: { finding_id: "fictional" } } })
  // @ts-expect-error The retired verification status must fail at compile time.
  await apiClient.PATCH("/api/v1/findings/{finding_id}", { params: { path: { finding_id: "fictional" } }, body: { verification_status: "active_confirmed" } })
}
