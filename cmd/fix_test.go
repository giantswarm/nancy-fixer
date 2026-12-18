package cmd

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/nancy-fixer/pkg/nancy"
)

func TestIgnorePolicyFromFlags(t *testing.T) {
	for _, pruneUnused := range []bool{false, true} {
		command := &cobra.Command{}
		command.Flags().Bool("report-overdue-ignores", true, "")
		command.Flags().Int("max-ignore-age-days", 120, "")
		command.Flags().Bool("prune-unused-ignores", pruneUnused, "")

		policy, err := ignorePolicyFromFlags(command)
		require.NoError(t, err)
		require.Equal(t, nancy.IgnorePolicy{ReportOverdue: true, MaxAgeDays: 120, PruneUnused: pruneUnused}, policy)
	}
	require.NoError(t, fixCmd.ParseFlags(nil))
	policy, err := ignorePolicyFromFlags(fixCmd)
	require.NoError(t, err)
	require.False(t, policy.PruneUnused)
}
