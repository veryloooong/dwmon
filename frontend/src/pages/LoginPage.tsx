import { useState, type FormEvent } from "react"
import { Alert, Badge, Button, Center, Group, PasswordInput, Stack, Text, TextInput, Title } from "@mantine/core"
import { useNavigate } from "react-router-dom"

import { useAuth } from "../auth/AuthContext"

export function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    setError(null)
    try {
      await login(username, password)
      navigate("/", { replace: true })
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed")
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Center mih="100vh" p="md" style={{ backgroundColor: "var(--dw-bg)" }}>
      <form
        onSubmit={handleSubmit}
        className="dw-panel"
        style={{ width: "100%", maxWidth: 380, padding: 24 }}
      >
        <Stack gap="md">
          <Group justify="space-between">
            <Title order={3} className="dw-mono" style={{ letterSpacing: "0.05em" }}>
              DWMON
            </Title>
            <Badge size="xs" variant="outline" color="cyan">
              TLP:AMBER
            </Badge>
          </Group>
          <Text size="xs" c="dimmed">
            Authorized passive monitoring workbench · Never test leaked credentials against live systems.
          </Text>

          <TextInput
            label="Username"
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.currentTarget.value)}
          />
          <PasswordInput
            label="Password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.currentTarget.value)}
          />

          {error && (
            <Alert color="red" variant="light" title="Sign in failed">
              {error}
            </Alert>
          )}

          <Button type="submit" color="cyan" loading={submitting} fullWidth>
            Sign in
          </Button>
        </Stack>
      </form>
    </Center>
  )
}
