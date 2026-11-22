import { useAuth } from '../contexts/AuthContext'
import { useDisplayTimezone } from '../utils/datetime'

/**
 * Two zones, kept apart on purpose:
 *
 * - `timezone` names the day buckets the server built. Workers build days in the
 *   account's saved zone, or UTC when none is saved. The page must ask for the
 *   same zone, or the day it asks for does not exist.
 * - `displayTimezone` is the browser's zone. Every time on screen is shown in it.
 */
export function useTimelineTimezone() {
  const { user } = useAuth()
  return {
    timezone: user?.timezone || 'UTC',
    displayTimezone: useDisplayTimezone(),
  }
}
