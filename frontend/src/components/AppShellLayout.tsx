import { useQuery } from "@tanstack/react-query"
import {
  ActionIcon,
  AppShell,
  Box,
  Button,
  Group,
  Indicator,
  NavLink,
  Text,
  Tooltip,
  useMantineColorScheme,
} from "@mantine/core"
import { useDisclosure } from "@mantine/hooks"
import { Spotlight, spotlight, type SpotlightActionData } from "@mantine/spotlight"
import {
  Activity,
  Bell,
  Database,
  FileSearch,
  History,
  LayoutDashboard,
  Menu as MenuIcon,
  Moon,
  Search,
  Settings,
  Shield,
  Sun,
  User,
  Users,
} from "lucide-react"
import type { ReactNode } from "react"
import { Link, useLocation, useNavigate } from "react-router-dom"

import { apiFetch } from "../api/client"
import type { NotificationOut, Paginated } from "../api/types"
import { useAuth } from "../auth/AuthContext"

const NAV_ITEMS = [
  { label: "Overview", to: "/", icon: LayoutDashboard },
  { label: "Findings", to: "/findings", icon: Shield },
  { label: "Accounts", to: "/accounts", icon: Users },
  { label: "Runs", to: "/runs", icon: Activity },
  { label: "Notifications", to: "/notifications", icon: Bell },
  { label: "Sources", to: "/sources", icon: Database },
  { label: "Settings", to: "/settings", icon: Settings },
  { label: "Audit log", to: "/audit", icon: History },
]

export function AppShellLayout({ children }: { children: ReactNode }) {
  const [opened, { toggle }] = useDisclosure(true)
  const { colorScheme, setColorScheme } = useMantineColorScheme()
  const { user, logout, isAdmin } = useAuth()
  const location = useLocation()
  const navigate = useNavigate()

  const { data: unreadData } = useQuery({
    queryKey: ["notifications", "unread-count"],
    queryFn: () => apiFetch<Paginated<NotificationOut>>("/notifications?unread_only=true&limit=5"),
    refetchInterval: 30_000,
    enabled: Boolean(user),
  })

  const unreadCount = unreadData?.total ?? 0
  const nextScheme = colorScheme === "dark" ? "light" : "dark"
  const toggleLabel = colorScheme === "dark" ? "Switch to light mode" : "Switch to dark mode"

  const spotlightActions: SpotlightActionData[] = [
    ...NAV_ITEMS.map((item) => ({
      id: item.to,
      label: item.label,
      description: `Open ${item.label} view`,
      onClick: () => navigate(item.to),
      leftSection: <item.icon size={16} />,
    })),
    {
      id: "filter-p1",
      label: "P1 Candidates",
      description: "Filter Findings to severity=p1_candidate",
      onClick: () => navigate("/findings?severity=p1_candidate"),
      leftSection: <FileSearch size={16} />,
    },
  ]

  return (
    <>
      <Spotlight
        actions={spotlightActions}
        nothingFound="No matching views..."
        highlightQuery
        searchProps={{
          leftSection: <Search size={16} />,
          placeholder: "Jump to view or filter...",
        }}
      />
      <AppShell
        header={{ height: 48 }}
        navbar={{ width: 220, breakpoint: "sm", collapsed: { desktop: !opened, mobile: !opened } }}
        padding="md"
        styles={{
          main: { backgroundColor: "var(--dw-bg)", minHeight: "100vh" },
          header: { backgroundColor: "var(--dw-surface)", borderBottom: "1px solid var(--dw-border)" },
          navbar: { backgroundColor: "var(--dw-surface)", borderRight: "1px solid var(--dw-border)" },
        }}
      >
        <AppShell.Header>
          <Group h="100%" px="sm" justify="space-between" wrap="nowrap">
            <Group gap="xs" wrap="nowrap">
              <ActionIcon variant="subtle" onClick={toggle} aria-label="Toggle navigation">
                <MenuIcon size={16} />
              </ActionIcon>
              <Text
                component={Link}
                to="/"
                fw={700}
                size="sm"
                className="dw-mono"
                style={{ letterSpacing: "0.06em", color: "inherit", textDecoration: "none" }}
              >
                DWMON
              </Text>
            </Group>

            <Group gap="xs" wrap="nowrap">
              <Button
                size="xs"
                variant="default"
                leftSection={<Search size={13} />}
                onClick={() => spotlight.open()}
                style={{ borderColor: "var(--dw-border)", backgroundColor: "var(--dw-surface-elevated)" }}
              >
                Quick jump (Ctrl+K)
              </Button>

              <Tooltip label="Notification bell">
                <Indicator label={unreadCount} size={14} disabled={unreadCount === 0} color="cyan">
                  <ActionIcon
                    variant="subtle"
                    aria-label="Notification bell"
                    onClick={() => navigate("/notifications")}
                  >
                    <Bell size={16} />
                  </ActionIcon>
                </Indicator>
              </Tooltip>

              <Tooltip label={toggleLabel}>
                <ActionIcon
                  variant="subtle"
                  aria-label={toggleLabel}
                  onClick={() => setColorScheme(nextScheme)}
                >
                  {colorScheme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
                </ActionIcon>
              </Tooltip>
            </Group>
          </Group>
        </AppShell.Header>

        <AppShell.Navbar p="xs">
          <Box style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", height: "100%" }}>
            <Box style={{ display: "flex", flexDirection: "column", gap: 2 }}>
              {NAV_ITEMS.filter((item) => item.to !== "/audit" || isAdmin).map((item) => {
                const active =
                  item.to === "/" ? location.pathname === "/" : location.pathname.startsWith(item.to)
                return (
                  <NavLink
                    key={item.to}
                    component={Link}
                    to={item.to}
                    label={item.label}
                    leftSection={<item.icon size={15} />}
                    active={active}
                    color="cyan"
                    styles={{
                      root: { borderRadius: 5, fontSize: 13, fontWeight: active ? 600 : 400 },
                    }}
                  />
                )
              })}
            </Box>

            <Box
              pt="xs"
              mt="xs"
              style={{
                borderTop: "1px solid var(--dw-border)",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
              }}
            >
              <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
                <User size={15} style={{ flexShrink: 0, color: "var(--dw-text-muted)" }} />
                <Text size="xs" fw={500} className="dw-mono" truncate>
                  {user?.username ?? "user"}
                </Text>
              </Group>
              <Button size="compact-xs" variant="subtle" color="red" onClick={logout} style={{ flexShrink: 0 }}>
                Sign out
              </Button>
            </Box>
          </Box>
        </AppShell.Navbar>

        <AppShell.Main>{children}</AppShell.Main>
      </AppShell>
    </>
  )
}
