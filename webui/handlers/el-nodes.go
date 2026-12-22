package handlers

import (
	"net/http"
	"time"

	"github.com/ethpandaops/bootnodoor/bootnode/elconfig"
	"github.com/ethpandaops/bootnodoor/nodes"
)

// ELNodes handles the EL nodes page and its AJAX refresh (?ajax=1).
func (fh *FrontendHandler) ELNodes(w http.ResponseWriter, r *http.Request) {
	elTable := fh.bootnodeService.ELTable()
	if elTable == nil {
		http.Error(w, "EL table not configured", http.StatusNotImplemented)
		return
	}

	// Get current fork ID from EL config via ENR manager
	currentForkDigest := ""

	var forkScoringInfo *nodes.ForkScoringInfo

	if enrMgr := fh.bootnodeService.ENRManager(); enrMgr != nil {
		if elFilter := enrMgr.GetELFilter(); elFilter != nil {
			// Use a very high block/time to get the latest fork
			currentForkID := elFilter.GetCurrentForkID(999999999, uint64(time.Now().Unix()))
			currentForkDigest = formatForkDigest(currentForkID.Hash)

			// For EL, scoring uses the genesis fork ID and the current fork ID.
			genesisForkID := elconfig.ForkID{}
			if allForkIDs := elFilter.GetAllForkIDs(); len(allForkIDs) > 0 {
				genesisForkID = allForkIDs[0] // First fork is always genesis
			}

			forkScoringInfo = &nodes.ForkScoringInfo{
				CurrentForkDigest:  currentForkID.Hash,
				GenesisForkDigest:  genesisForkID.Hash,
				PreviousForkDigest: [4]byte{}, // EL doesn't track previous fork
				// TODO: Add grace period support
				GracePeriodEnd: time.Time{},
			}
		}
	}

	pageData := fh.newNodeListPageData(layerEL, elTable, currentForkDigest, forkScoringInfo)
	fh.serveNodeList(w, r, pageData, "Execution Layer Nodes")
}
