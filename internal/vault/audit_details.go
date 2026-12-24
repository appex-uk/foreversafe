package vault

import (
	"fmt"

	"github.com/appexuk/foreversafe/internal/crypto"
)

func (u *Unlocked) addAuditDetail(c *Contents, detail AuditDetail) {
	detail.Seq = uint64(len(u.Vault.Audit))
	c.Version = AuditContentVersion
	c.AuditDetails = append(c.AuditDetails, detail)
}

func (c *Contents) verifyAuditDetails(events []Event) error {
	for i, detail := range c.AuditDetails {
		if detail.Seq >= uint64(len(events)) || (i > 0 && detail.Seq <= c.AuditDetails[i-1].Seq) ||
			!validUUID(detail.CompartmentID) || validateName(detail.CompartmentName) != nil {
			return fmt.Errorf("%w: invalid audit detail", ErrFormat)
		}
		event := events[detail.Seq]
		isItem := detail.Action == "item_created" || detail.Action == "item_updated" ||
			detail.Action == "item_removed" || detail.Action == "item_renamed" || detail.Action == "item_moved"
		if isItem {
			if !validUUID(detail.ItemID) || validateName(detail.ItemName) != nil ||
				(detail.Kind != KindPassword && detail.Kind != KindNote && detail.Kind != KindDocument) {
				return fmt.Errorf("%w: invalid item audit detail", ErrFormat)
			}
		} else if detail.ItemID != "" || detail.ItemName != "" || detail.Kind != "" {
			return fmt.Errorf("%w: unexpected item audit detail", ErrFormat)
		}
		switch detail.Action {
		case "item_created", "item_updated", "item_removed":
			if event.Type != EventContentUpdated || detail.PreviousName != "" || detail.DestinationID != "" || detail.DestinationName != "" {
				return fmt.Errorf("%w: inconsistent item audit detail", ErrFormat)
			}
		case "item_renamed":
			if event.Type != EventContentUpdated || validateName(detail.PreviousName) != nil || detail.DestinationID != "" || detail.DestinationName != "" {
				return fmt.Errorf("%w: inconsistent rename audit detail", ErrFormat)
			}
		case "compartment_created", "compartment_renamed":
			want := EventCompartmentCreated
			if detail.Action == "compartment_renamed" {
				want = EventCompartmentRenamed
				if validateName(detail.PreviousName) != nil {
					return fmt.Errorf("%w: invalid previous compartment name", ErrFormat)
				}
			} else if detail.PreviousName != "" {
				return fmt.Errorf("%w: unexpected previous compartment name", ErrFormat)
			}
			fields, err := crypto.Dec(event.Payload)
			if event.Type != want || err != nil || len(fields) != 1 || string(fields[0]) != detail.CompartmentID ||
				detail.DestinationID != "" || detail.DestinationName != "" {
				return fmt.Errorf("%w: inconsistent compartment audit detail", ErrFormat)
			}
		case "item_moved":
			fields, err := crypto.Dec(event.Payload)
			if event.Type != EventItemMoved || err != nil || len(fields) != 2 || string(fields[0]) != detail.CompartmentID ||
				string(fields[1]) != detail.DestinationID || !validUUID(detail.DestinationID) ||
				validateName(detail.DestinationName) != nil || detail.PreviousName != "" {
				return fmt.Errorf("%w: inconsistent move audit detail", ErrFormat)
			}
		default:
			return fmt.Errorf("%w: unknown audit detail action", ErrFormat)
		}
	}
	return nil
}
