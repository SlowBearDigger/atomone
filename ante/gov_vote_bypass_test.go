package ante_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"

	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/x/authz"

	"github.com/atomone-hub/atomone/ante"
	"github.com/atomone-hub/atomone/app/helpers"
	govv1 "github.com/atomone-hub/atomone/x/gov/types/v1"
)

// TestVoteSpamDecoratorBypass tests that the GovVoteDecorator can be bypassed using nested MsgExec
func TestVoteSpamDecoratorBypass(t *testing.T) {
	atomoneApp := helpers.Setup(t)
	ctx := atomoneApp.NewUncachedContext(true, tmproto.Header{})
	decorator := ante.NewGovVoteDecorator(atomoneApp.AppCodec(), atomoneApp.StakingKeeper)
	stakingKeeper := atomoneApp.StakingKeeper

	// Get validators to ensure chain state is valid
	vals, err := stakingKeeper.GetAllValidators(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, vals)

	// Get delegator (this account was created during setup)
	delegator, err := atomoneApp.AccountKeeper.Accounts.Indexes.Number.MatchExact(ctx, 0)
	require.NoError(t, err)

	// Ensure delegator has 0 stake (or less than 1 ATONE)
	delegations, err := stakingKeeper.GetAllDelegatorDelegations(ctx, delegator)
	require.NoError(t, err)
	for _, del := range delegations {
		delValAddr, err := stakingKeeper.ValidatorAddressCodec().StringToBytes(del.GetValidatorAddr())
		require.NoError(t, err)
		_, _, err = stakingKeeper.Undelegate(ctx, delegator, delValAddr, del.GetShares())
		require.NoError(t, err)
	}

	// Create vote message
	voteMsg := govv1.NewMsgVote(
		delegator,
		1, // Proposal ID
		govv1.VoteOption_VOTE_OPTION_YES,
		"bypass-test",
	)

	// 1. Verify direct MsgVote fails (due to 0 stake)
	err = decorator.ValidateVoteMsgs(ctx, []sdk.Msg{voteMsg})
	require.Error(t, err, "Direct MsgVote should fail with insufficient stake")

	// 2. Wrap in MsgExec (1 level)
	execMsg1 := authz.NewMsgExec(delegator, []sdk.Msg{voteMsg})

	// Verify 1-level nested MsgExec fails (it should be caught by validAuthz)
	err = decorator.ValidateVoteMsgs(ctx, []sdk.Msg{&execMsg1})
	require.Error(t, err, "1-level nested MsgExec should fail")

	// 3. Wrap in MsgExec (2 levels)
	execMsg2 := authz.NewMsgExec(delegator, []sdk.Msg{&execMsg1})

	// Verify 2-level nested MsgExec PASSES (bypass!)
	err = decorator.ValidateVoteMsgs(ctx, []sdk.Msg{&execMsg2})
	require.NoError(t, err, "2-level nested MsgExec should pass (vulnerability confirmed)")
}
