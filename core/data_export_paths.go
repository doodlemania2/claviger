package core

import (
	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/dialect"
)

// dataExportEmailExp matches the rows whose email is the subject's. problem is
// not empty when the subject has no usable address: an address nobody proved is
// not an identity (security audit L3).
func dataExportEmailExp(d dialect.Dialect, subject *Record) (exp dbx.Expression, problem string) {
	email := subject.Email()

	if !subject.Verified() {
		return nil, "the subject's email address is not verified"
	}

	if email == "" {
		return nil, "the subject has no email address"
	}

	return dbx.NewExp(d.NoCaseEqual("[[email]]", "{:__email}"), dbx.Params{"__email": email}), ""
}

// dataExportBareIdExp matches the rows whose field p holds the subject's id; a
// bare id needs the collection it belongs to.
func dataExportBareIdExp(col *Collection, f Field, p string, subCol *Collection, subject *Record) dbx.Expression {
	exp := dbx.Expression(dbx.HashExp{p: subject.Id})

	switch {
	case p == "actorId" && col.Fields.GetByName("actorCollection") != nil:
		exp = dbx.And(exp, dbx.HashExp{"actorCollection": subCol.Name})
	case p == "targetId" && col.Fields.GetByName("targetCollection") != nil:
		exp = dbx.And(exp, dbx.HashExp{"targetCollection": subCol.Name})
	case col.Fields.GetByName("collectionRef") != nil && f.Type() == FieldTypeText:
		exp = dbx.And(exp, dbx.HashExp{"collectionRef": subCol.Id})
	}

	return exp
}
